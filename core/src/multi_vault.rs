//! Multi-vault mounting, org-key envelope custody, and collection RBAC
//! enforcement (`MT-CLIENT-001`, MULTI_TENANT_ORG_DESIGN DR-1/DR-2/DR-3).
//!
//! A [`MultiVaultRegistry`] holds one personal vault (always mounted for the
//! account) plus zero or more organization vaults that the caller has
//! **confirmed** membership in. Org vault keys are never stored in clear on the
//! server: each mount opens the member's `org_members.key_envelope`
//! (`persona-dev-env-1`, 80 bytes) locally with the member's X25519 account
//! private key ([`crate::sync::account_key::AccountKeyPair`]) via
//! [`open_group_key`], yielding the 32-byte `org_key`. Plaintext `org_key`
//! bytes live in [`zeroize::Zeroizing`] memory, are redacted from `Debug`, and
//! are wiped on unmount/drop.
//!
//! Forward-secrecy gate: when a member's envelope was sealed at an older key
//! epoch (`member_epoch < org_key_epoch`, e.g. after a member removal rotated
//! `org_key`), [`OrgKeyState::StaleEnvelope`] still lets the member switch to
//! the org vault to read locally cached items, but **blocks producing new
//! sync-encryption keys** via [`MultiVaultRegistry::org_key_for_sync`] until a
//! re-sealed envelope is fetched through [`MultiVaultRegistry::refresh_org_envelope`].
//! The HTTP discovery/client side lives in `multi_vault::remote` (feature
//! `remote-auth`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use zeroize::Zeroizing;

use crate::authz::{
    authorize, authorize_with_collection, AuthzAction, AuthzContext, AuthzDecision, AuthzPrincipal,
    AuthzResource, CollectionPermission,
};
use crate::sync::envelope::{open_group_key, ENVELOPE_LEN};
use crate::{PersonaError, Result};

#[cfg(feature = "remote-auth")]
mod remote;
#[cfg(feature = "remote-auth")]
pub use remote::*;

/// Which vault a sync or authorization operation targets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VaultTarget {
    /// The account's personal vault (`VaultScope("personal", account_id)` on the server).
    Personal,
    /// A shared organization vault (`VaultScope("org", org_id)` on the server).
    Org { org_id: String },
}

impl VaultTarget {
    /// Construct an org target after validating `org_id`.
    pub fn org(org_id: impl Into<String>) -> Result<Self> {
        let org_id = org_id.into();
        validate_org_id(&org_id)?;
        Ok(Self::Org { org_id })
    }

    /// Server `vault_type` discriminator (`"personal"` or `"org"`).
    pub fn vault_type(&self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Org { .. } => "org",
        }
    }

    /// `X-Persona-Vault` header value (`"personal"` or `"org:<org_id>"`).
    pub fn selector_header(&self) -> String {
        match self {
            Self::Personal => "personal".to_string(),
            Self::Org { org_id } => format!("org:{org_id}"),
        }
    }

    /// Parse an `X-Persona-Vault` header value (strict: unknown forms → error).
    pub fn from_selector_header(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed == "personal" {
            return Ok(Self::Personal);
        }
        if let Some(org_id) = trimmed.strip_prefix("org:") {
            return Self::org(org_id.to_owned());
        }
        Err(PersonaError::InvalidInput(format!(
            "invalid vault selector {trimmed:?} (expected 'personal' or 'org:<org_id>')"
        ))
        .into())
    }

    pub fn org_id(&self) -> Option<&str> {
        match self {
            Self::Personal => None,
            Self::Org { org_id } => Some(org_id),
        }
    }
}

fn validate_org_id(org_id: &str) -> Result<()> {
    if org_id.is_empty()
        || org_id.len() > 128
        || org_id.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(PersonaError::InvalidInput(
            "org_id must be 1..=128 bytes without whitespace or control characters".to_string(),
        )
        .into());
    }
    Ok(())
}

/// Decrypted-transport member key envelope (from `GET /orgs/{org_id}/key-envelope`
/// with `key_envelope` already base64-decoded).
#[derive(Clone, PartialEq, Eq)]
pub struct OrgKeyEnvelope {
    pub org_id: String,
    pub account_id: String,
    pub role: String,
    pub status: String,
    pub member_epoch: i64,
    pub org_key_epoch: i64,
    pub key_envelope: Vec<u8>,
}

impl fmt::Debug for OrgKeyEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrgKeyEnvelope")
            .field("org_id", &self.org_id)
            .field("account_id", &self.account_id)
            .field("role", &self.role)
            .field("status", &self.status)
            .field("member_epoch", &self.member_epoch)
            .field("org_key_epoch", &self.org_key_epoch)
            .field("envelope_bytes", &self.key_envelope.len())
            .finish()
    }
}

/// Static metadata of an organization membership for mounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgVaultMeta {
    pub org_id: String,
    pub name: String,
    /// `family` | `team` | `enterprise`.
    pub kind: String,
    /// `owner` | `admin` | `manager` | `user` | `custom`.
    pub role: String,
    /// Membership status; mounting requires `"confirmed"`.
    pub status: String,
}

/// Epoch currency of the locally unwrapped `org_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgKeyState {
    /// `member_epoch >= org_key_epoch` — safe to encrypt new sync payloads.
    Current { epoch: i64 },
    /// `member_epoch < org_key_epoch` — read cached data only; fetch a re-sealed envelope before syncing.
    StaleEnvelope {
        member_epoch: i64,
        org_key_epoch: i64,
    },
}

/// One mounted vault (personal or organization). Never exposes `Debug` of key bytes.
pub struct MountedVault {
    target: VaultTarget,
    name: String,
    org_kind: Option<String>,
    my_role: Option<String>,
    org_key: Option<Zeroizing<[u8; 32]>>,
    key_state: Option<OrgKeyState>,
    collections: BTreeMap<String, CollectionPermission>,
}

impl fmt::Debug for MountedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountedVault")
            .field("target", &self.target)
            .field("name", &self.name)
            .field("org_kind", &self.org_kind)
            .field("my_role", &self.my_role)
            .field("has_org_key", &self.org_key.is_some())
            .field("key_state", &self.key_state)
            .field("collection_count", &self.collections.len())
            .finish()
    }
}

impl MountedVault {
    pub fn target(&self) -> &VaultTarget {
        &self.target
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn org_kind(&self) -> Option<&str> {
        self.org_kind.as_deref()
    }

    pub fn my_role(&self) -> Option<&str> {
        self.my_role.as_deref()
    }

    pub fn key_state(&self) -> Option<OrgKeyState> {
        self.key_state
    }

    /// The unwrapped 32-byte `org_key` for local encryption/decryption.
    /// Callers must never log or persist these bytes; use
    /// [`Self::ensure_syncable`] before encrypting new sync payloads.
    pub fn org_key(&self) -> Option<&[u8; 32]> {
        self.org_key.as_deref()
    }

    pub fn collections(&self) -> &BTreeMap<String, CollectionPermission> {
        &self.collections
    }

    pub fn collection_permission(&self, collection_id: &str) -> Option<CollectionPermission> {
        self.collections.get(collection_id).copied()
    }

    /// Whether new sync payloads may be encrypted for this vault right now.
    pub fn ensure_syncable(&self) -> Result<()> {
        match (&self.target, self.key_state) {
            (VaultTarget::Personal, _) => Ok(()),
            (VaultTarget::Org { .. }, Some(OrgKeyState::Current { .. }))
                if self.org_key.is_some() =>
            {
                Ok(())
            }
            (VaultTarget::Org { org_id }, Some(OrgKeyState::StaleEnvelope { member_epoch, org_key_epoch })) => {
                Err(PersonaError::Forbidden(format!(
                    "org vault {org_id} key envelope is stale (member_epoch {member_epoch} < org_key_epoch {org_key_epoch}); fetch a re-sealed envelope before syncing"
                ))
                .into())
            }
            (VaultTarget::Org { org_id }, _) => Err(PersonaError::Forbidden(format!(
                "org vault {org_id} is not unlocked with a current org_key"
            ))
            .into()),
        }
    }
}

/// Holds the personal vault plus every mounted organization vault for one
/// signed-in account, tracks the active vault for UI switching, and adjudicates
/// collection permissions on top of [`crate::authz::authorize`].
pub struct MultiVaultRegistry {
    account_id: String,
    active: VaultTarget,
    personal: MountedVault,
    orgs: BTreeMap<String, MountedVault>,
}

impl fmt::Debug for MultiVaultRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiVaultRegistry")
            .field("account_id", &self.account_id)
            .field("active", &self.active)
            .field("mounted_orgs", &self.orgs.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl MultiVaultRegistry {
    /// A fresh registry with only the account's personal vault mounted and active.
    pub fn new(account_id: impl Into<String>) -> Result<Self> {
        let account_id = account_id.into();
        if account_id.trim().is_empty() {
            return Err(
                PersonaError::InvalidInput("account_id must not be empty".to_string()).into(),
            );
        }
        let personal = MountedVault {
            target: VaultTarget::Personal,
            name: "Personal".to_string(),
            org_kind: None,
            my_role: None,
            org_key: None,
            key_state: None,
            collections: BTreeMap::new(),
        };
        Ok(Self {
            account_id,
            active: VaultTarget::Personal,
            personal,
            orgs: BTreeMap::new(),
        })
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn active_target(&self) -> &VaultTarget {
        &self.active
    }

    pub fn active_vault(&self) -> &MountedVault {
        self.get(&self.active)
            .expect("active vault invariant is maintained by set_active/mount/unmount")
    }

    pub fn personal_vault(&self) -> &MountedVault {
        &self.personal
    }

    pub fn org_vault(&self, org_id: &str) -> Option<&MountedVault> {
        self.orgs.get(org_id)
    }

    pub fn get(&self, target: &VaultTarget) -> Option<&MountedVault> {
        match target {
            VaultTarget::Personal => Some(&self.personal),
            VaultTarget::Org { org_id } => self.orgs.get(org_id),
        }
    }

    /// Deterministic list of mounted vaults: personal first, then orgs sorted by id.
    pub fn mounted_targets(&self) -> Vec<VaultTarget> {
        let mut out = Vec::with_capacity(self.orgs.len() + 1);
        out.push(VaultTarget::Personal);
        out.extend(
            self.orgs
                .keys()
                .map(|id| VaultTarget::Org { org_id: id.clone() }),
        );
        out
    }

    pub fn mounted_count(&self) -> usize {
        1 + self.orgs.len()
    }

    /// Switch the active vault. Fails (without changing the current selection)
    /// when an org vault is not mounted — never silently falls back to personal
    /// on an explicit switch to a vault the user cannot access.
    pub fn set_active(&mut self, target: VaultTarget) -> Result<()> {
        match &target {
            VaultTarget::Personal => {
                self.active = target;
                Ok(())
            }
            VaultTarget::Org { org_id } => {
                let Some(v) = self.orgs.get(org_id) else {
                    return Err(PersonaError::NotFound(format!(
                        "organization vault {org_id} is not mounted"
                    ))
                    .into());
                };
                if v.org_key.is_none() {
                    return Err(PersonaError::Forbidden(format!(
                        "organization vault {org_id} is locked"
                    ))
                    .into());
                }
                self.active = target;
                Ok(())
            }
        }
    }

    /// Open `envelope` with `account_secret` (the X25519 account private key)
    /// and mount (or re-mount) the organization vault. Fail-closed:
    /// membership `status` must be `"confirmed"` on both `meta` and `envelope`,
    /// `org_id` must match, epochs must be positive, and the envelope AEAD tag
    /// must verify against `account_secret`.
    pub fn mount_org(
        &mut self,
        meta: OrgVaultMeta,
        envelope: &OrgKeyEnvelope,
        account_secret: &[u8; 32],
        collections: BTreeMap<String, CollectionPermission>,
    ) -> Result<()> {
        validate_org_id(&meta.org_id)?;
        if meta.org_id != envelope.org_id {
            return Err(PersonaError::InvalidInput(
                "org metadata id does not match key envelope org_id".to_string(),
            )
            .into());
        }
        if meta.status != "confirmed" || envelope.status != "confirmed" {
            return Err(PersonaError::Forbidden(format!(
                "org vault {} requires confirmed membership to mount",
                meta.org_id
            ))
            .into());
        }
        if envelope.member_epoch <= 0 || envelope.org_key_epoch <= 0 {
            return Err(
                PersonaError::InvalidInput("org key epochs must be positive".to_string()).into(),
            );
        }
        if envelope.key_envelope.len() != ENVELOPE_LEN {
            return Err(PersonaError::InvalidInput(format!(
                "org key envelope must be {ENVELOPE_LEN} bytes, got {}",
                envelope.key_envelope.len()
            ))
            .into());
        }
        let key = open_group_key(&envelope.key_envelope, account_secret)?;
        self.orgs.insert(
            meta.org_id.clone(),
            MountedVault {
                target: VaultTarget::Org {
                    org_id: meta.org_id,
                },
                name: meta.name,
                org_kind: Some(meta.kind),
                my_role: Some(meta.role),
                org_key: Some(Zeroizing::new(key)),
                key_state: Some(key_state_for(envelope)),
                collections,
            },
        );
        Ok(())
    }

    /// Replace the envelope (and unwrapped key) of an already-mounted org after
    /// a key rotation / re-envelope, preserving name/kind/collection map.
    pub fn refresh_org_envelope(
        &mut self,
        envelope: &OrgKeyEnvelope,
        account_secret: &[u8; 32],
    ) -> Result<()> {
        let Some(existing) = self.orgs.get(&envelope.org_id) else {
            return Err(PersonaError::NotFound(format!(
                "organization vault {} is not mounted",
                envelope.org_id
            ))
            .into());
        };
        let meta = OrgVaultMeta {
            org_id: envelope.org_id.clone(),
            name: existing.name.clone(),
            kind: existing.org_kind.clone().unwrap_or_default(),
            role: envelope.role.clone(),
            status: envelope.status.clone(),
        };
        let collections = existing.collections.clone();
        self.mount_org(meta, envelope, account_secret, collections)
    }

    /// Replace the effective collection permissions of a mounted org (revoked
    /// grants disappear immediately; unknown future permission strings are
    /// never constructed into `CollectionPermission`).
    pub fn update_collections(
        &mut self,
        org_id: &str,
        collections: BTreeMap<String, CollectionPermission>,
    ) -> Result<()> {
        let Some(v) = self.orgs.get_mut(org_id) else {
            return Err(PersonaError::NotFound(format!(
                "organization vault {org_id} is not mounted"
            ))
            .into());
        };
        v.collections = collections;
        Ok(())
    }

    /// Unmount an org vault (wiping its `org_key`). If it was active, the active
    /// selection falls back to `Personal`. Returns `true` when a mount was removed.
    pub fn unmount_org(&mut self, org_id: &str) -> bool {
        let removed = self.orgs.remove(org_id).is_some();
        if removed
            && matches!(&self.active, VaultTarget::Org { org_id: active_id } if active_id == org_id)
        {
            self.active = VaultTarget::Personal;
        }
        removed
    }

    /// Retain only org vaults whose `org_id` is in `keep` (pruning orgs the
    /// account left, was revoked from, or that got suspended). Returns the
    /// unmounted `org_id`s in sorted order.
    pub fn retain_orgs(&mut self, keep: &BTreeSet<String>) -> Vec<String> {
        let to_remove: Vec<String> = self
            .orgs
            .keys()
            .filter(|id| !keep.contains(*id))
            .cloned()
            .collect();
        for id in &to_remove {
            self.unmount_org(id);
        }
        to_remove
    }

    pub fn is_syncable(&self, target: &VaultTarget) -> bool {
        self.get(target)
            .is_some_and(|v| v.ensure_syncable().is_ok())
    }

    /// Borrow the `org_key` for **encrypting new sync payloads** (or `None` for
    /// the personal vault, whose sync key belongs to `SyncSession`). Refuses
    /// stale or missing org envelopes — sync code cannot accidentally write new
    /// ciphertext under a rotated-out `org_key`.
    pub fn org_key_for_sync(&self, target: &VaultTarget) -> Result<Option<&[u8; 32]>> {
        let Some(v) = self.get(target) else {
            return Err(
                PersonaError::NotFound(format!("vault {:?} is not mounted", target)).into(),
            );
        };
        v.ensure_syncable()?;
        Ok(v.org_key())
    }

    /// Adjudicate an action on an item inside a mounted vault's collection.
    /// - Personal vault: delegates to the base `authorize` policy (no org
    ///   collection dimension).
    /// - Org vault: fails closed (`Denied`) if the org is not mounted or
    ///   `collection_id` is absent from the member's effective grants; otherwise
    ///   composes [`authorize_with_collection`].
    pub fn authorize_item(
        &self,
        target: &VaultTarget,
        collection_id: Option<&str>,
        principal: &AuthzPrincipal,
        resource: &AuthzResource,
        action: AuthzAction,
        ctx: &AuthzContext,
    ) -> AuthzDecision {
        match target {
            VaultTarget::Personal => authorize(principal, resource, action, ctx),
            VaultTarget::Org { org_id } => {
                let denied_no_grant = |reason: &str| AuthzDecision::Denied {
                    reason: reason.to_string(),
                };
                let Some(v) = self.orgs.get(org_id) else {
                    return denied_no_grant("organization vault is not mounted for this account");
                };
                let Some(permission) = collection_id.and_then(|c| v.collection_permission(c))
                else {
                    return denied_no_grant("no effective grant on this collection");
                };
                authorize_with_collection(principal, resource, action, ctx, permission)
            }
        }
    }
}

fn key_state_for(envelope: &OrgKeyEnvelope) -> OrgKeyState {
    if envelope.member_epoch < envelope.org_key_epoch {
        OrgKeyState::StaleEnvelope {
            member_epoch: envelope.member_epoch,
            org_key_epoch: envelope.org_key_epoch,
        }
    } else {
        OrgKeyState::Current {
            epoch: envelope.org_key_epoch,
        }
    }
}

#[cfg(test)]
mod tests;
