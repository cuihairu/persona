use super::*;

/// Local session policy: read/use/sign and the write surface
/// (create/update/delete) are allowed (stateful gating is guarded by the
/// service layer); export always requires explicit confirmation at the
/// calling edge — non-interactive contexts are refused outright.
pub(super) fn authorize_local(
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
pub(super) fn authorize_token(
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
pub(super) fn authorize_agent_key(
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

pub(super) fn resource_label(resource: &AuthzResource) -> &'static str {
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
