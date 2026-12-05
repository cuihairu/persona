use super::*;

// ----- V1-AUTHZ-002: the shared gate takes the caller's principal + context -----

/// The service gate routes all three principal classes through the same
/// policy decision point and keeps each class's own limits: token scope
/// (in-scope read allowed, out-of-scope identity denied, write verbs not
/// grantable, agent keys untouchable), agent sign-only binding (own key
/// signs, a different key and every other action is denied), and the local
/// session's data-plane allowlist.
#[tokio::test]
async fn shared_gate_takes_all_three_principals_and_keeps_their_limits() {
    use crate::authz::{AuthzContext, AuthzPrincipal, AuthzResource};
    use crate::models::credential::SshKeyData;

    let (service, _db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Gate A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Gate B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let ssh_key = service
        .create_credential(
            identity_a.id,
            "Gate Signing Key".to_string(),
            CredentialType::SshKey,
            SecurityLevel::High,
            &CredentialData::SshKey(SshKeyData {
                private_key: "-----BEGIN".to_string(),
                public_key: "ssh-ed25519 AAA".to_string(),
                key_type: "ed25519".to_string(),
                passphrase: None,
            }),
        )
        .await
        .unwrap();

    let local = || AuthzPrincipal::LocalSession;
    let token_in_scope = || AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_a.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let token_out_of_scope = || AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_b.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let agent_on_own_key = || AuthzPrincipal::AgentKey {
        credential_id: ssh_key.id,
        identity_id: identity_a.id,
    };
    let agent_on_other_key = || AuthzPrincipal::AgentKey {
        credential_id: Uuid::new_v4(),
        identity_id: identity_a.id,
    };
    let cred_a = AuthzResource::Credential {
        identity_id: identity_a.id,
        credential_type: CredentialType::Password,
    };

    // Local session: the data-plane read passes (state gates clean here).
    service
        .ensure_authorized_as(
            &local(),
            AuthzContext::LOCAL,
            &AuthzResource::Vault,
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_or_else(|e| panic!("local session read must pass the shared gate: {e}"));

    // Connect token: in-scope read allowed; the same gate refuses the
    // out-of-scope identity, a write verb, and agent keys.
    service
        .ensure_authorized_as(
            &token_in_scope(),
            AuthzContext::CONNECT,
            &cred_a,
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_or_else(|e| panic!("in-scope token read must pass: {e}"));
    let err = service
        .ensure_authorized_as(
            &token_out_of_scope(),
            AuthzContext::CONNECT,
            &cred_a,
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("outside token scope")),
        "{err}"
    );
    let err = service
        .ensure_authorized_as(
            &token_in_scope(),
            AuthzContext::CONNECT,
            &cred_a,
            crate::authz::AuthzAction::Create,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    let err = service
        .ensure_authorized_as(
            &token_in_scope(),
            AuthzContext::CONNECT,
            &AuthzResource::SshKey {
                credential_id: ssh_key.id,
                identity_id: identity_a.id,
            },
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("agent keys")),
        "{err}"
    );

    // Agent key: signs with its own binding only; a different key, a read,
    // and a non-interactive export are all the same gate's denials.
    service
        .ensure_authorized_as(
            &agent_on_own_key(),
            AuthzContext::AGENT,
            &AuthzResource::SshKey {
                credential_id: ssh_key.id,
                identity_id: identity_a.id,
            },
            crate::authz::AuthzAction::Sign,
        )
        .await
        .unwrap_or_else(|e| panic!("own-key sign must pass: {e}"));
    let err = service
        .ensure_authorized_as(
            &agent_on_other_key(),
            AuthzContext::AGENT,
            &AuthzResource::SshKey {
                credential_id: ssh_key.id,
                identity_id: identity_a.id,
            },
            crate::authz::AuthzAction::Sign,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("different key")),
        "{err}"
    );
    // Cross-bound request (`V1-AUTHZ-008`): same key, but the principal's
    // identity binding points elsewhere — the ruling judges both bindings.
    let agent_cross_identity = || AuthzPrincipal::AgentKey {
        credential_id: ssh_key.id,
        identity_id: identity_b.id,
    };
    let err = service
        .ensure_authorized_as(
            &agent_cross_identity(),
            AuthzContext::AGENT,
            &AuthzResource::SshKey {
                credential_id: ssh_key.id,
                identity_id: identity_a.id,
            },
            crate::authz::AuthzAction::Sign,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("different identity")),
        "{err}"
    );
    let err = service
        .ensure_authorized_as(
            &agent_on_own_key(),
            AuthzContext::AGENT,
            &cred_a,
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::Forbidden(_))
        ),
        "{err}"
    );
}

/// A2 through the principal-aware gate: once any host locks the shared row,
/// the same gate refuses an in-scope token read and an own-key agent sign
/// even though their policy decisions were Allowed; the local session's
/// process-local gate refuses in the same shape it always has.
#[tokio::test]
async fn locked_shared_row_refuses_token_and_agent_principals_at_the_gate() {
    use crate::authz::{AuthzAction, AuthzContext, AuthzPrincipal, AuthzResource};
    use crate::models::credential::SshKeyData;

    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("gate-authz.vault"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let mut locker = PersonaService::new(db.clone()).await.unwrap();
    let mut caller = PersonaService::new(
        Database::from_file(dir.path().join("gate-authz.vault"))
            .await
            .unwrap(),
    )
    .await
    .unwrap();

    locker.set_session_armer("desktop");
    locker.initialize_user("master-pin").await.unwrap();
    assert!(matches!(
        locker.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    // The caller face needs its own unlock before seeding resources.
    caller.set_session_armer("caller");
    assert!(matches!(
        caller.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));

    let identity_a = caller
        .create_identity("Lock A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let ssh_key = caller
        .create_credential(
            identity_a.id,
            "Lock Signing Key".to_string(),
            CredentialType::SshKey,
            SecurityLevel::High,
            &CredentialData::SshKey(SshKeyData {
                private_key: "-----BEGIN".to_string(),
                public_key: "ssh-ed25519 AAA".to_string(),
                key_type: "ed25519".to_string(),
                passphrase: None,
            }),
        )
        .await
        .unwrap();
    let cred_a = AuthzResource::Credential {
        identity_id: identity_a.id,
        credential_type: CredentialType::Password,
    };
    let key_resource = AuthzResource::SshKey {
        credential_id: ssh_key.id,
        identity_id: identity_a.id,
    };
    let token_in_scope = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_a.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let agent_on_own_key = AuthzPrincipal::AgentKey {
        credential_id: ssh_key.id,
        identity_id: identity_a.id,
    };

    // Unlocked row: both non-local principals pass the same gate.
    caller
        .ensure_authorized_as(
            &token_in_scope,
            AuthzContext::CONNECT,
            &cred_a,
            AuthzAction::Read,
        )
        .await
        .unwrap_or_else(|e| panic!("token read must pass while unlocked: {e}"));
    caller
        .ensure_authorized_as(
            &agent_on_own_key,
            AuthzContext::AGENT,
            &key_resource,
            AuthzAction::Sign,
        )
        .await
        .unwrap_or_else(|e| panic!("agent sign must pass while unlocked: {e}"));

    // Any host locks: the gate refuses both principals with VaultLocked —
    // the A2 shape — before any resource is touched.
    locker.lock().await;
    for (principal, ctx, resource, action, label) in [
        (
            &token_in_scope,
            AuthzContext::CONNECT,
            &cred_a,
            AuthzAction::Read,
            "token read",
        ),
        (
            &agent_on_own_key,
            AuthzContext::AGENT,
            &key_resource,
            AuthzAction::Sign,
            "agent sign",
        ),
    ] {
        let err = caller
            .ensure_authorized_as(principal, ctx, resource, action)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<PersonaError>(),
                Some(PersonaError::VaultLocked(_))
            ),
            "{label} must be refused by the shared row after a lock: {err}"
        );
    }

    // The locker's re-unlock releases the gate for both principals.
    locker.set_session_armer("desktop");
    assert!(matches!(
        locker.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    caller
        .ensure_authorized_as(
            &token_in_scope,
            AuthzContext::CONNECT,
            &cred_a,
            AuthzAction::Read,
        )
        .await
        .unwrap_or_else(|e| panic!("token read must pass after re-unlock: {e}"));
    caller
        .ensure_authorized_as(
            &agent_on_own_key,
            AuthzContext::AGENT,
            &key_resource,
            AuthzAction::Sign,
        )
        .await
        .unwrap_or_else(|e| panic!("agent sign must pass after re-unlock: {e}"));
}
