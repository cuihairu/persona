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

mod collection;
mod decisions;
mod management;
mod scope;
