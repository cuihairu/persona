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
