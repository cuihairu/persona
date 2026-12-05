use super::*;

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
                    authorize(&AuthzPrincipal::LocalSession, resource, action, ctx).is_allowed(),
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
