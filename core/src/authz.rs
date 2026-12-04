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

/// Authorization action. `Read` reads metadata/data, `Use` uses credentials
/// within this vault (decrypt-and-reveal, signing assertions), `Export` moves
/// the secret itself out (crosses the vault boundary), `Sign` signs external
/// data with a key (SSH agent data plane). `Create`/`Update`/`Delete`
/// (`V1-AUTHZ-001`) are the local write/management surface — each is
/// independently decidable; they are never grantable to Connect tokens (the
/// Connect write surface is undecided) nor to agent keys, so any write
/// combination defaults to deny for non-local principals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthzAction {
    Read,
    /// The secret (or a field of it) leaves the vault into the OS clipboard.
    /// Deliberately distinct from [`Self::Read`] (reveal in the UI): a
    /// "reveal but do not copy" policy needs the two decisions to be
    /// separable (`V1-AUTHZ-006`).
    Copy,
    Use,
    Export,
    Sign,
    Create,
    Update,
    Delete,
}

impl AuthzAction {
    /// Connect verb conversion: `read`/`use` can be granted to tokens (`use`
    /// serves the signing/code-output endpoints, export is never granted);
    /// export/sign are not Connect verbs (no corresponding endpoint).
    pub fn connect_verb(self) -> Option<ConnectVerb> {
        match self {
            Self::Read => Some(ConnectVerb::Read),
            Self::Use => Some(ConnectVerb::Use),
            // Copy is a local-face clipboard action (the NMH bridge
            // adjudicates as a local session), not a remote API verb. Write
            // actions are not Connect verbs either: the Connect write
            // surface is deliberately undecided, so tokens default-deny them.
            Self::Copy | Self::Export | Self::Sign | Self::Create | Self::Update | Self::Delete => {
                None
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Copy => "copy",
            Self::Use => "use",
            Self::Export => "export",
            Self::Sign => "sign",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// The three-tier protection vocabulary (`V1-SEC-001` mapping, made
/// executable in `V1-SEC-002`): `Normal` = [`crate::models::credential::SecurityLevel::Low`]
/// and `Medium`, `Sensitive` = `High`, `RootSecret` = `Critical`.
///
/// The tiers are policy inputs to the resource-level gates, not a fourth
/// principal class: a tier answers "what protection posture does this
/// credential carry", the ruling still answers "may this principal do this
/// action". `V1-SEC-001` pins the documented mapping and the unknown-value
/// fallback (unknown levels load as `Medium`, i.e. `Normal` — never
/// escalated).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectionTier {
    Normal,
    Sensitive,
    RootSecret,
}

impl ProtectionTier {
    /// Map a credential's security level to its protection tier.
    pub fn for_level(level: &crate::models::credential::SecurityLevel) -> Self {
        use crate::models::credential::SecurityLevel as L;
        match level {
            L::Low | L::Medium => Self::Normal,
            L::High => Self::Sensitive,
            L::Critical => Self::RootSecret,
        }
    }

    /// Map a wallet's security level to its protection tier (`V1-SEC-004`):
    /// wallets carry their own vocabulary (`WalletSecurityLevel`), and the
    /// posture mirrors the credential mapping — a maximum-protection wallet
    /// holds root-secret-grade material (mnemonics, private keys).
    pub fn for_wallet_level(level: &crate::models::wallet::WalletSecurityLevel) -> Self {
        use crate::models::wallet::WalletSecurityLevel as W;
        match level {
            W::Low | W::Medium => Self::Normal,
            W::High => Self::Sensitive,
            W::Maximum => Self::RootSecret,
        }
    }

    /// Stable label for structured audit rows and policy reasons.
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Sensitive => "sensitive",
            Self::RootSecret => "root_secret",
        }
    }
}

/// Per-tier protection policy knobs (`V1-SEC-002`). The v1 default grants
/// every tier the full action set the ruling allows — the documented
/// "all tiers uniform" baseline — while the knobs give the protection
/// config a concrete place to bite (copy denial first; the tier re-auth
/// window lands with `V1-SEC-003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierProtectionPolicy {
    /// Whether clipboard export (`AuthzAction::Copy`) is granted for this
    /// tier. `true` in the v1 default for every tier.
    pub allow_copy: bool,
    /// Whether plaintext export (`AuthzAction::Export` through the export
    /// gates) is granted for this tier (`V1-SEC-004`). `true` in the v1
    /// default for every tier; denying it refuses the plaintext export
    /// faces (CLI `--include-sensitive`, desktop wallet export) while the
    /// same credential's legitimate use stays open.
    pub allow_export: bool,
    /// Whether fill (`AuthzAction::Use` through the fill gate) is granted
    /// for this tier. `true` in the v1 default for every tier.
    pub allow_fill: bool,
    /// Operation re-auth window in seconds (`V1-SEC-003`): when set, the
    /// copy/fill gates on this tier require a fresh operation-scoped
    /// verification (master-password re-auth / a bridge user gesture) no
    /// older than the window; an expired or missing verification makes the
    /// gate return [`PersonaError::ReauthRequired`]. `None` = no
    /// per-operation re-auth (the v1 uniform baseline). The window binds to
    /// the action that was verified, not to the credential — and to local
    /// faces only: tokens and agents keep their plain rulings.
    pub reauth_window_secs: Option<u64>,
}

/// Default sensitive-operations re-auth window: five minutes, matching the
/// auto-lock posture's sensitive timeout default
/// (`sensitive_operation_timeout_secs`).
pub const DEFAULT_SENSITIVE_REAUTH_WINDOW_SECS: u64 = 300;

impl Default for TierProtectionPolicy {
    fn default() -> Self {
        Self {
            allow_copy: true,
            allow_fill: true,
            allow_export: true,
            reauth_window_secs: None,
        }
    }
}

impl TierProtectionPolicy {
    /// The shipped default for a tier (`V1-SEC-003`): every knob granted,
    /// and only the Sensitive tier carries an operation re-auth window.
    /// RootSecret's protection is the independent unlock layer itself
    /// (`V1-SEC-005` — the service-level root gate), not a policy knob.
    pub fn for_tier(tier: ProtectionTier) -> Self {
        match tier {
            ProtectionTier::Normal | ProtectionTier::RootSecret => Self::default(),
            ProtectionTier::Sensitive => Self {
                reauth_window_secs: Some(DEFAULT_SENSITIVE_REAUTH_WINDOW_SECS),
                ..Self::default()
            },
        }
    }
}

/// Authorization principal. `LocalSession` = an authenticated local session
/// (stateful gating lives in the service layer); `ConnectToken` = the browser
/// extension automation token (carries its three-dimensional scope);
/// `AgentKey` = a signing key held by the SSH agent.
#[derive(Debug, Clone)]
pub enum AuthzPrincipal {
    LocalSession,
    ConnectToken {
        scope: ConnectTokenScope,
    },
    AgentKey {
        credential_id: Uuid,
        identity_id: Uuid,
    },
}

impl AuthzPrincipal {
    /// Principal kind label for structured audit rows (`V1-AUDIT-001`): the
    /// stable prefix identifying the caller class ("local_session" /
    /// "connect_token" / "agent_key"). Wiring layers append the concrete
    /// identifier where one exists (token fingerprint, key credential id),
    /// keeping secrets (token plaintext, key material) out of the label.
    pub fn principal_kind(&self) -> &'static str {
        match self {
            Self::LocalSession => "local_session",
            Self::ConnectToken { .. } => "connect_token",
            Self::AgentKey { .. } => "agent_key",
        }
    }

    /// Concrete audit label for the shared gate's ruling rows
    /// (`V1-AUDIT-002`): the caller class plus the identifier this layer
    /// actually holds — `local_session`, `connect_token` (the unified gate
    /// sees only the token's scope; the token-plane wiring that owns the row
    /// appends the fingerprint in its own denial audits), or
    /// `agent_key:<credential id>`. Labels never carry secret material
    /// (token plaintext, key bytes).
    pub fn principal_label(&self) -> String {
        match self {
            Self::LocalSession => "local_session".to_string(),
            Self::ConnectToken { .. } => "connect_token".to_string(),
            Self::AgentKey { credential_id, .. } => format!("agent_key:{credential_id}"),
        }
    }
}

/// The resource being accessed.
#[derive(Debug, Clone)]
pub enum AuthzResource {
    /// Vault level (listing, metadata, management surface).
    Vault,
    /// The whole-vault encrypted backup management surface (`V1-AUTHZ-011`):
    /// creating/pushing a backup, restoring the vault from one, and deleting
    /// a server-side backup version. The backup is the vault in another
    /// clothing, so managing it is vault-level management — judged per
    /// operation (create/restore/delete map to the three write actions) and
    /// refused outright for every non-local principal (no backup endpoint
    /// exists on the Connect or agent faces, and none may launder one).
    Backup,
    /// The E2EE sync group management surface (`V1-AUTHZ-013`): authorizing
    /// a device into the group, revoking a device, and rotating the group
    /// key — judged per operation (authorize→create, revoke→delete,
    /// rotate→update) and refused outright for every non-local principal:
    /// the Connect data plane (read/use of credentials) must never be able
    /// to trigger a membership or key-material change.
    Sync,
    /// A specific identity.
    Identity { id: Uuid },
    /// A credential entry under a specific identity.
    Credential {
        identity_id: Uuid,
        credential_type: CredentialType,
    },
    /// A stored passkey under its identity (`V1-AUTHZ-009`): the resource
    /// both assertion protocol faces (browser bridge and OS passkey
    /// provider) are judged against.
    Passkey { identity_id: Uuid },
    /// A signing key held by the SSH agent. Both bindings travel with the
    /// resource (`V1-AUTHZ-008`): the ruling judges the key binding AND the
    /// identity binding — an agent key cannot act across either.
    SshKey {
        credential_id: Uuid,
        identity_id: Uuid,
    },
}

/// Authorization context: the calling origin and interactivity. When
/// `interactive = false`, any `InteractionRequired` ruling collapses to a
/// denial (no fulfillment edge is available).
#[derive(Debug, Clone, Copy)]
pub struct AuthzContext {
    pub origin: &'static str,
    pub interactive: bool,
}

impl AuthzContext {
    /// Local entry (CLI/desktop).
    pub const LOCAL: Self = Self {
        origin: "local",
        interactive: true,
    };
    /// Connect automation endpoint (unattended, never interactive).
    pub const CONNECT: Self = Self {
        origin: "connect",
        interactive: false,
    };
    /// SSH agent (interactivity goes through the approval handler / biometrics, not this decision layer's concern).
    pub const AGENT: Self = Self {
        origin: "ssh-agent",
        interactive: false,
    };
}

/// The ruling. `Allowed` lets it through; `InteractionRequired` requires the
/// calling edge to fulfill it (confirmation dialog / biometrics) and counts as
/// unauthorized until fulfilled; `Denied` refuses outright.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzDecision {
    Allowed,
    InteractionRequired { reason: String },
    Denied { reason: String },
}

impl AuthzDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// The ruling's reason string for structured audit rows (`V1-AUDIT-001`):
    /// `Denied`/`InteractionRequired` carry one, plain `Allowed` has none.
    pub fn audit_reason(&self) -> Option<&str> {
        match self {
            Self::Allowed => None,
            Self::InteractionRequired { reason } | Self::Denied { reason } => Some(reason),
        }
    }
}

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

/// Local session policy: read/use/sign and the write surface
/// (create/update/delete) are allowed (stateful gating is guarded by the
/// service layer); export always requires explicit confirmation at the
/// calling edge — non-interactive contexts are refused outright.
fn authorize_local(
    resource: &AuthzResource,
    action: AuthzAction,
    ctx: &AuthzContext,
) -> AuthzDecision {
    match action {
        AuthzAction::Read
        // v1 parity: a local session may copy wherever it may reveal. The
        // distinction is decidable so the protection tiers can deny `copy`
        // alone once a per-tier config lands (`V1-SEC-002`).
        | AuthzAction::Copy
        | AuthzAction::Use
        | AuthzAction::Sign
        | AuthzAction::Create
        | AuthzAction::Update
        | AuthzAction::Delete => AuthzDecision::Allowed,
        AuthzAction::Export => {
            let reason = format!(
                "export of {} requires explicit user confirmation",
                resource_label(resource)
            );
            if ctx.interactive {
                AuthzDecision::InteractionRequired { reason }
            } else {
                AuthzDecision::Denied { reason }
            }
        }
    }
}

/// Connect token policy: verb set conversion (anything not `read` is refused)
/// plus the three-dimensional scope (identity × type × verb). Out-of-scope
/// resources are refused in the same shape, which the endpoint layer maps to a
/// 404 form.
fn authorize_token(
    scope: &ConnectTokenScope,
    resource: &AuthzResource,
    action: AuthzAction,
) -> AuthzDecision {
    let Some(verb) = action.connect_verb() else {
        return AuthzDecision::Denied {
            reason: format!(
                "verb '{}' is not grantable to connect tokens",
                action.label()
            ),
        };
    };
    if !scope.allows_verb(verb) {
        return AuthzDecision::Denied {
            reason: format!("token scope does not grant '{}'", action.label()),
        };
    }
    match resource {
        AuthzResource::Vault => AuthzDecision::Allowed,
        AuthzResource::Identity { id } => {
            if scope.allows_identity(id) {
                AuthzDecision::Allowed
            } else {
                AuthzDecision::Denied {
                    reason: "identity outside token scope".to_string(),
                }
            }
        }
        AuthzResource::Credential {
            identity_id,
            credential_type,
        } => {
            if scope.allows_identity(identity_id) && scope.allows_credential_type(credential_type) {
                AuthzDecision::Allowed
            } else {
                AuthzDecision::Denied {
                    reason: "credential outside token scope".to_string(),
                }
            }
        }
        // Tokens can never touch agent keys or passkeys (cross-context
        // isolation: neither is in the token scope vocabulary), and the
        // backup management surface is local-only outright (`V1-AUTHZ-011`).
        AuthzResource::SshKey { .. } => AuthzDecision::Denied {
            reason: "connect tokens cannot access agent keys".to_string(),
        },
        AuthzResource::Passkey { .. } => AuthzDecision::Denied {
            reason: "connect tokens cannot access passkeys".to_string(),
        },
        AuthzResource::Backup => AuthzDecision::Denied {
            reason: "connect tokens cannot manage backups".to_string(),
        },
        AuthzResource::Sync => AuthzDecision::Denied {
            reason: "connect tokens cannot manage sync".to_string(),
        },
    }
}

/// Agent key policy: the only capability is signing with its own key under
/// its own identity binding (`V1-AUTHZ-008` — a cross-bound request fails on
/// either mismatch; conditional policy such as host rules / rate limits /
/// confirmation counts is guarded at the mechanism layer by the agent's
/// `PolicyEnforcer`); key material is never read or exported through the
/// agent.
fn authorize_agent_key(
    principal: &AuthzPrincipal,
    resource: &AuthzResource,
    action: AuthzAction,
    ctx: &AuthzContext,
) -> AuthzDecision {
    let AuthzPrincipal::AgentKey {
        credential_id,
        identity_id,
        ..
    } = principal
    else {
        return AuthzDecision::Denied {
            reason: "internal: non-agent principal".to_string(),
        };
    };
    match (resource, action) {
        (
            AuthzResource::SshKey {
                credential_id: target,
                identity_id: target_identity,
            },
            AuthzAction::Sign,
        ) => {
            if target != credential_id {
                AuthzDecision::Denied {
                    reason: "sign request targets a different key".to_string(),
                }
            } else if target_identity != identity_id {
                AuthzDecision::Denied {
                    reason: "sign request is bound to a different identity".to_string(),
                }
            } else {
                AuthzDecision::Allowed
            }
        }
        (_, AuthzAction::Export) => {
            let reason = "agent key export requires explicit user confirmation".to_string();
            if ctx.interactive {
                AuthzDecision::InteractionRequired { reason }
            } else {
                AuthzDecision::Denied { reason }
            }
        }
        _ => AuthzDecision::Denied {
            reason: "agent keys only support signing".to_string(),
        },
    }
}

fn resource_label(resource: &AuthzResource) -> &'static str {
    match resource {
        AuthzResource::Vault => "the vault",
        AuthzResource::Backup => "vault backups",
        AuthzResource::Sync => "the sync group",
        AuthzResource::Identity { .. } => "an identity",
        AuthzResource::Credential { .. } => "credential data",
        AuthzResource::Passkey { .. } => "a passkey",
        AuthzResource::SshKey { .. } => "an agent key",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::token::ConnectVerb;

    fn read_scope() -> ConnectTokenScope {
        ConnectTokenScope {
            identities: vec![],
            item_types: vec![],
            verbs: vec![ConnectVerb::Read],
        }
    }

    fn cred(identity_id: Uuid) -> AuthzResource {
        AuthzResource::Credential {
            identity_id,
            credential_type: CredentialType::Password,
        }
    }

    /// Deny unauthorized: a token without the read verb, a token requesting a
    /// non-Connect verb, and an agent key requesting a non-signing action are
    /// all Denied.
    #[test]
    fn deny_unauthorized_actions() {
        let no_read = ConnectTokenScope {
            verbs: vec![],
            ..read_scope()
        };
        let d = authorize(
            &AuthzPrincipal::ConnectToken { scope: no_read },
            &AuthzResource::Vault,
            AuthzAction::Read,
            &AuthzContext::CONNECT,
        );
        assert!(matches!(d, AuthzDecision::Denied { .. }));

        // Token requests use/export/sign: the read-only scope did not grant
        // use (export/sign are not Connect verbs in the first place, so no
        // scope could ever grant them).
        for action in [AuthzAction::Use, AuthzAction::Export, AuthzAction::Sign] {
            let d = authorize(
                &AuthzPrincipal::ConnectToken {
                    scope: read_scope(),
                },
                &cred(Uuid::new_v4()),
                action,
                &AuthzContext::CONNECT,
            );
            assert!(
                matches!(d, AuthzDecision::Denied { .. }),
                "{action:?} must be denied for tokens"
            );
        }

        // Agent keys can only sign; read/use are refused outright.
        let key = AuthzPrincipal::AgentKey {
            credential_id: Uuid::new_v4(),
            identity_id: Uuid::new_v4(),
        };
        for action in [AuthzAction::Read, AuthzAction::Use] {
            let d = authorize(
                &key,
                &AuthzResource::SshKey {
                    credential_id: Uuid::new_v4(),
                    identity_id: Uuid::new_v4(),
                },
                action,
                &AuthzContext::AGENT,
            );
            assert!(matches!(d, AuthzDecision::Denied { .. }));
        }
    }

    /// The backup management ruling (`V1-AUTHZ-011`): create (push), restore
    /// and delete are three separate judgments; the local face is allowed on
    /// all of them without prompting, while a connect token and an agent key
    /// are refused on every one — the refusal is an error from the same pure
    /// gate the calling edges consult, so a denied principal never reaches a
    /// side effect.
    #[test]
    fn backup_management_is_local_only_per_operation() {
        use AuthzAction::{Create, Delete, Update};

        // The local face: all three management operations pass, and the
        // gate never demands a confirmation for them.
        for action in [Create, Update, Delete] {
            ensure_backup_management_allowed(action)
                .unwrap_or_else(|e| panic!("local {action:?} must be allowed: {e}"));
        }

        // A connect token cannot create, restore, or delete backups — the
        // write actions die at the verb gate (not Connect verbs at all), and
        // even a read probe is refused by the explicit local-only arm, so no
        // future verb grant could open the surface either.
        let wide = ConnectTokenScope {
            identities: vec![Uuid::new_v4()],
            item_types: vec![crate::connect::token::ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        };
        let token = AuthzPrincipal::ConnectToken { scope: wide };
        for action in [Create, Update, Delete] {
            let err = ensure_backup_management_as(&token, AuthzContext::CONNECT, action)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("is not grantable to connect tokens"),
                "{action:?}: unexpected refusal: {err}"
            );
        }
        let err = ensure_backup_management_as(&token, AuthzContext::CONNECT, AuthzAction::Read)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot manage backups"),
            "read probe: unexpected refusal: {err}"
        );

        // An agent key has no backup face either (sign-only principal).
        let agent = AuthzPrincipal::AgentKey {
            credential_id: Uuid::new_v4(),
            identity_id: Uuid::new_v4(),
        };
        for action in [Create, Update, Delete] {
            let err = ensure_backup_management_as(&agent, AuthzContext::AGENT, action)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("only support signing"),
                "{action:?}: unexpected refusal: {err}"
            );
        }
    }

    /// The sync management ruling (`V1-AUTHZ-013`): authorize, revoke and
    /// group-key rotation are three separate judgments on the sync group;
    /// the local face passes all of them, while a data-plane credential
    /// (connect token) and an agent key are refused on every one — a
    /// credential reader must never be able to trigger a membership or
    /// key-material change.
    #[test]
    fn sync_management_is_local_only_per_operation() {
        use AuthzAction::{Create, Delete, Update};

        // The local face: all three management operations pass.
        for action in [Create, Update, Delete] {
            ensure_sync_management_allowed(action)
                .unwrap_or_else(|e| panic!("local {action:?} must be allowed: {e}"));
        }

        // A connect token (the data-plane credential) cannot authorize,
        // revoke, or rotate — the write actions die at the verb gate, and
        // even a read probe is refused by the explicit local-only arm.
        let wide = ConnectTokenScope {
            identities: vec![Uuid::new_v4()],
            item_types: vec![crate::connect::token::ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        };
        let token = AuthzPrincipal::ConnectToken { scope: wide };
        for action in [Create, Update, Delete] {
            let err = ensure_sync_management_as(&token, AuthzContext::CONNECT, action)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("is not grantable to connect tokens"),
                "{action:?}: unexpected refusal: {err}"
            );
        }
        let err = ensure_sync_management_as(&token, AuthzContext::CONNECT, AuthzAction::Read)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot manage sync"),
            "read probe: unexpected refusal: {err}"
        );

        // An agent key has no sync face either (sign-only principal).
        let agent = AuthzPrincipal::AgentKey {
            credential_id: Uuid::new_v4(),
            identity_id: Uuid::new_v4(),
        };
        for action in [Create, Update, Delete] {
            let err = ensure_sync_management_as(&agent, AuthzContext::AGENT, action)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("only support signing"),
                "{action:?}: unexpected refusal: {err}"
            );
        }
    }

    /// Cross-context access: a token only sees identities/types within scope;
    /// an agent key only signs its own key; tokens and agent keys are mutually
    /// invisible.
    #[test]
    fn cross_context_access_is_denied() {
        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();
        let scoped = ConnectTokenScope {
            identities: vec![id_a],
            ..read_scope()
        };
        let principal = AuthzPrincipal::ConnectToken { scope: scoped };

        // Visible inside A, refused inside B.
        assert!(authorize(
            &principal,
            &cred(id_a),
            AuthzAction::Read,
            &AuthzContext::CONNECT
        )
        .is_allowed());
        assert!(matches!(
            authorize(
                &principal,
                &cred(id_b),
                AuthzAction::Read,
                &AuthzContext::CONNECT
            ),
            AuthzDecision::Denied { .. }
        ));
        // Identity objects are isolated by scope too.
        assert!(matches!(
            authorize(
                &principal,
                &AuthzResource::Identity { id: id_b },
                AuthzAction::Read,
                &AuthzContext::CONNECT
            ),
            AuthzDecision::Denied { .. }
        ));
        // Sensitive type outside scope (SSH keys are never visible by exclusion, even with empty item_types).
        let ssh_cred = AuthzResource::Credential {
            identity_id: id_a,
            credential_type: CredentialType::SshKey,
        };
        assert!(matches!(
            authorize(
                &principal,
                &ssh_cred,
                AuthzAction::Read,
                &AuthzContext::CONNECT
            ),
            AuthzDecision::Denied { .. }
        ));
        // Token touching an agent key: refused as cross-context.
        assert!(matches!(
            authorize(
                &principal,
                &AuthzResource::SshKey {
                    credential_id: Uuid::new_v4(),
                    identity_id: Uuid::new_v4(),
                },
                AuthzAction::Read,
                &AuthzContext::CONNECT
            ),
            AuthzDecision::Denied { .. }
        ));
        // Passkeys sit outside the token scope vocabulary too (`V1-AUTHZ-009`).
        assert!(matches!(
            authorize(
                &principal,
                &AuthzResource::Passkey { identity_id: id_a },
                AuthzAction::Read,
                &AuthzContext::CONNECT
            ),
            AuthzDecision::Denied { .. }
        ));
        // The local face keeps v1 parity: use on a passkey is allowed (the
        // per-row gate and the stateful re-auth gate live in the service).
        assert!(authorize(
            &AuthzPrincipal::LocalSession,
            &AuthzResource::Passkey { identity_id: id_a },
            AuthzAction::Use,
            &AuthzContext::LOCAL
        )
        .is_allowed());

        // Agent key signing someone else's key: refused on key mismatch.
        let key = AuthzPrincipal::AgentKey {
            credential_id: Uuid::new_v4(),
            identity_id: Uuid::new_v4(),
        };
        assert!(matches!(
            authorize(
                &key,
                &AuthzResource::SshKey {
                    credential_id: Uuid::new_v4(),
                    identity_id: Uuid::new_v4(),
                },
                AuthzAction::Sign,
                &AuthzContext::AGENT
            ),
            AuthzDecision::Denied { .. }
        ));
        // Cross-bound request (`V1-AUTHZ-008`): the key matches but the
        // identity binding does not — the ruling judges both bindings and
        // names the crossed one.
        let (own_key_id, own_identity_id) = match key {
            AuthzPrincipal::AgentKey {
                credential_id,
                identity_id,
            } => (credential_id, identity_id),
            _ => unreachable!(),
        };
        let d = authorize(
            &key,
            &AuthzResource::SshKey {
                credential_id: own_key_id,
                identity_id: Uuid::new_v4(),
            },
            AuthzAction::Sign,
            &AuthzContext::AGENT,
        );
        assert!(
            matches!(&d, AuthzDecision::Denied { reason } if reason.contains("different identity")),
            "{d:?}"
        );
        // Signing its own key under its own identity: allowed (conditional
        // policy lives in the PolicyEnforcer).
        let own = AuthzResource::SshKey {
            credential_id: own_key_id,
            identity_id: own_identity_id,
        };
        assert!(authorize(&key, &own, AuthzAction::Sign, &AuthzContext::AGENT).is_allowed());
    }

    /// Sensitive export: a local session's export always requires interactive
    /// fulfillment; a non-interactive context (an unattended calling edge) is
    /// refused outright and never "waits for a confirmation that will never
    /// come".
    #[test]
    fn sensitive_export_requires_interaction() {
        let d = authorize(
            &AuthzPrincipal::LocalSession,
            &AuthzResource::Vault,
            AuthzAction::Export,
            &AuthzContext::LOCAL,
        );
        assert!(matches!(d, AuthzDecision::InteractionRequired { .. }));

        let d = authorize(
            &AuthzPrincipal::LocalSession,
            &AuthzResource::Vault,
            AuthzAction::Export,
            &AuthzContext::CONNECT,
        );
        assert!(matches!(d, AuthzDecision::Denied { .. }));

        // Agent key export follows the same rule (there is no export path today; this is the policy boundary for a future path).
        let key = AuthzPrincipal::AgentKey {
            credential_id: Uuid::new_v4(),
            identity_id: Uuid::new_v4(),
        };
        let d = authorize(
            &key,
            &AuthzResource::SshKey {
                credential_id: Uuid::new_v4(),
                identity_id: Uuid::new_v4(),
            },
            AuthzAction::Export,
            &AuthzContext::AGENT,
        );
        assert!(matches!(d, AuthzDecision::Denied { .. }));

        // Read/use/sign are allowed identically in interactive and non-interactive contexts (stateful gating is a separate matter).
        for ctx in [&AuthzContext::LOCAL, &AuthzContext::CONNECT] {
            assert!(authorize(
                &AuthzPrincipal::LocalSession,
                &cred(Uuid::new_v4()),
                AuthzAction::Read,
                ctx
            )
            .is_allowed());
            assert!(authorize(
                &AuthzPrincipal::LocalSession,
                &cred(Uuid::new_v4()),
                AuthzAction::Use,
                ctx
            )
            .is_allowed());
        }
    }

    /// Full-scope token visibility = the current allows_* semantics: empty =
    /// all (within legal types), vault-level read allowed.
    #[test]
    fn token_read_matrix_matches_scope_semantics() {
        let principal = AuthzPrincipal::ConnectToken {
            scope: read_scope(),
        };
        assert!(authorize(
            &principal,
            &AuthzResource::Vault,
            AuthzAction::Read,
            &AuthzContext::CONNECT
        )
        .is_allowed());

        // All legal types fully visible.
        for t in [
            CredentialType::Password,
            CredentialType::ApiKey,
            CredentialType::TwoFactor,
        ] {
            let r = AuthzResource::Credential {
                identity_id: Uuid::new_v4(),
                credential_type: t,
            };
            assert!(
                authorize(&principal, &r, AuthzAction::Read, &AuthzContext::CONNECT).is_allowed()
            );
        }
        // Illegal types (custom/wallet) are never visible.
        for t in [
            CredentialType::CryptoWallet,
            CredentialType::Custom("x".into()),
        ] {
            let r = AuthzResource::Credential {
                identity_id: Uuid::new_v4(),
                credential_type: t,
            };
            assert!(matches!(
                authorize(&principal, &r, AuthzAction::Read, &AuthzContext::CONNECT),
                AuthzDecision::Denied { .. }
            ));
        }
    }

    /// A token with the use verb (architecture correction batch 2):
    /// signing/code-output operations can be granted, while export and read
    /// paths outside signing are decided by scope; a pure-use token cannot
    /// read the data plane.
    #[test]
    fn token_use_verb_grants_use_but_never_export() {
        let id = Uuid::new_v4();
        let scope = ConnectTokenScope {
            identities: vec![id],
            item_types: vec![],
            verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        };
        let principal = AuthzPrincipal::ConnectToken { scope };

        // use is allowed on in-scope credentials; export/sign are always refused (not Connect verbs).
        assert!(authorize(
            &principal,
            &cred(id),
            AuthzAction::Use,
            &AuthzContext::CONNECT
        )
        .is_allowed());
        for action in [AuthzAction::Export, AuthzAction::Sign] {
            assert!(matches!(
                authorize(&principal, &cred(id), action, &AuthzContext::CONNECT),
                AuthzDecision::Denied { .. }
            ));
        }

        // Pure-use token: cannot read (read was not granted).
        let use_only = AuthzPrincipal::ConnectToken {
            scope: ConnectTokenScope {
                identities: vec![],
                item_types: vec![],
                verbs: vec![ConnectVerb::Use],
            },
        };
        assert!(matches!(
            authorize(
                &use_only,
                &cred(Uuid::new_v4()),
                AuthzAction::Read,
                &AuthzContext::CONNECT
            ),
            AuthzDecision::Denied { .. }
        ));
        assert!(authorize(
            &use_only,
            &cred(Uuid::new_v4()),
            AuthzAction::Use,
            &AuthzContext::CONNECT
        )
        .is_allowed());
    }

    /// Using and exporting an SSH private key are different actions with
    /// different rulings (acceptance criteria): an agent key's only capability
    /// is signing with its own key (produces a signature, never returns
    /// material); export is refused in an unattended agent context, and only
    /// interactive local sessions can carry it, with fulfillment required;
    /// key material is never visible to tokens.
    #[test]
    fn ssh_key_sign_and_export_are_different_decisions() {
        let credential_id = Uuid::new_v4();
        let identity_id = Uuid::new_v4();
        let key = AuthzPrincipal::AgentKey {
            credential_id,
            identity_id,
        };
        let own = AuthzResource::SshKey {
            credential_id,
            identity_id,
        };

        // Use (signing) allowed.
        assert!(authorize(&key, &own, AuthzAction::Sign, &AuthzContext::AGENT).is_allowed());
        // Export refused in an unattended agent context (fail-closed).
        assert!(matches!(
            authorize(&key, &own, AuthzAction::Export, &AuthzContext::AGENT),
            AuthzDecision::Denied { .. }
        ));
        // The same export action goes through in an interactive local session, but requires fulfillment at the calling edge.
        assert!(matches!(
            authorize(
                &AuthzPrincipal::LocalSession,
                &AuthzResource::Credential {
                    identity_id,
                    credential_type: CredentialType::SshKey,
                },
                AuthzAction::Export,
                &AuthzContext::LOCAL,
            ),
            AuthzDecision::InteractionRequired { .. }
        ));
        // Key material is never visible to tokens (even with the full read+use verb set).
        let token = AuthzPrincipal::ConnectToken {
            scope: ConnectTokenScope {
                identities: vec![],
                item_types: vec![],
                verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
            },
        };
        for action in [AuthzAction::Read, AuthzAction::Sign, AuthzAction::Export] {
            assert!(
                matches!(
                    authorize(&token, &own, action, &AuthzContext::CONNECT),
                    AuthzDecision::Denied { .. }
                ),
                "{action:?} 必须对密钥材料拒绝"
            );
        }
    }

    /// Ruling -> error conversion: only `Denied` produces `Forbidden` (with
    /// the original refusal reason); `Allowed` and `InteractionRequired`
    /// produce no error — the latter is fulfilled at the calling edge.
    #[test]
    fn denied_error_maps_only_denied() {
        assert!(denied_error(&AuthzDecision::Allowed).is_none());
        assert!(denied_error(&AuthzDecision::InteractionRequired {
            reason: "needs confirmation".into()
        })
        .is_none());

        let err = denied_error(&AuthzDecision::Denied {
            reason: "verb 'export' is not grantable to connect tokens".into(),
        })
        .unwrap();
        match err {
            PersonaError::Forbidden(msg) => {
                assert!(msg.starts_with("operation denied: "), "{msg}");
                assert!(msg.contains("verb 'export'"), "{msg}");
            }
            other => panic!("Denied must map to Forbidden, got {other:?}"),
        }
    }

    /// `V1-AUTHZ-001`: create/update/delete are each independently decidable
    /// and default-deny outside the local session — a Connect token (even with
    /// the maximal grantable read+use scope) can never write, and agent keys
    /// keep their sign-only capability.
    #[test]
    fn write_actions_are_decidable_and_default_deny() {
        for action in [
            AuthzAction::Create,
            AuthzAction::Update,
            AuthzAction::Delete,
        ] {
            // Not Connect verbs: no scope can ever grant them.
            assert!(action.connect_verb().is_none());

            // Local session: allowed on every resource kind, interactive or
            // not (write actions carry no interactivity gate).
            let resources = [
                AuthzResource::Vault,
                AuthzResource::Identity { id: Uuid::new_v4() },
                cred(Uuid::new_v4()),
                AuthzResource::SshKey {
                    credential_id: Uuid::new_v4(),
                    identity_id: Uuid::new_v4(),
                },
            ];
            for resource in &resources {
                for ctx in [&AuthzContext::LOCAL, &AuthzContext::CONNECT] {
                    assert!(
                        authorize(&AuthzPrincipal::LocalSession, resource, action, ctx)
                            .is_allowed(),
                        "local {action:?} must be allowed"
                    );
                }
            }

            // Connect token with the maximal grantable scope: denied on every
            // resource — ungranted combinations default to deny.
            let token = AuthzPrincipal::ConnectToken {
                scope: ConnectTokenScope {
                    identities: vec![],
                    item_types: vec![],
                    verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
                },
            };
            for resource in &resources {
                let d = authorize(&token, resource, action, &AuthzContext::CONNECT);
                let AuthzDecision::Denied { reason } = d else {
                    panic!("token {action:?} on {resource:?} must be denied");
                };
                assert!(
                    reason.contains("not grantable"),
                    "unexpected reason: {reason}"
                );
            }

            // Agent keys keep sign-only: write actions refused outright, on
            // their own key and everywhere else.
            let key_id = Uuid::new_v4();
            let key = AuthzPrincipal::AgentKey {
                credential_id: key_id,
                identity_id: Uuid::new_v4(),
            };
            for resource in [
                AuthzResource::SshKey {
                    credential_id: key_id,
                    identity_id: Uuid::new_v4(),
                },
                resources[1].clone(),
                resources[2].clone(),
            ] {
                let r = &resource;
                assert!(
                    matches!(
                        authorize(&key, r, action, &AuthzContext::AGENT),
                        AuthzDecision::Denied { .. }
                    ),
                    "agent key {action:?} on {r:?} must be denied"
                );
            }
        }

        // Distinct labels so structured audit lines can tell the three apart.
        assert_eq!(AuthzAction::Create.label(), "create");
        assert_eq!(AuthzAction::Update.label(), "update");
        assert_eq!(AuthzAction::Delete.label(), "delete");
    }

    /// `V1-AUDIT-001`: principals carry a stable kind label for structured
    /// audit rows, and rulings expose their reason (denied / interaction) or
    /// none (allowed).
    #[test]
    fn audit_labels_and_reasons_support_structured_rows() {
        assert_eq!(
            AuthzPrincipal::LocalSession.principal_kind(),
            "local_session"
        );
        assert_eq!(
            AuthzPrincipal::ConnectToken {
                scope: read_scope()
            }
            .principal_kind(),
            "connect_token"
        );
        assert_eq!(
            AuthzPrincipal::AgentKey {
                credential_id: Uuid::new_v4(),
                identity_id: Uuid::new_v4(),
            }
            .principal_kind(),
            "agent_key"
        );

        assert_eq!(AuthzDecision::Allowed.audit_reason(), None);
        assert_eq!(
            AuthzDecision::Denied {
                reason: "verb 'create' is not grantable to connect tokens".into()
            }
            .audit_reason(),
            Some("verb 'create' is not grantable to connect tokens")
        );
        assert_eq!(
            AuthzDecision::InteractionRequired {
                reason: "export needs confirmation".into()
            }
            .audit_reason(),
            Some("export needs confirmation")
        );
    }
}
