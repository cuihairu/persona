use super::*;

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
