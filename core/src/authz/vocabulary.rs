use super::*;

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
