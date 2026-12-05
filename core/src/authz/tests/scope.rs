use super::*;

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
        assert!(authorize(&principal, &r, AuthzAction::Read, &AuthzContext::CONNECT).is_allowed());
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
