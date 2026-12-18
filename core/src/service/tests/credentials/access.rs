use super::*;

#[tokio::test]
async fn automation_checks_owner_version_and_workspace() {
    let (db, service) = unlocked_service().await;
    WorkspaceRepository::new(db.clone())
        .create(&crate::models::Workspace::new(
            "/tmp/automation-test",
            "Automation".to_string(),
        ))
        .await
        .unwrap();
    let owner = service
        .create_identity("Owner".into(), IdentityType::Personal)
        .await
        .unwrap();
    let other = service
        .create_identity("Other".into(), IdentityType::Personal)
        .await
        .unwrap();
    let data = |key: &str, token: Option<String>, expiry| {
        CredentialData::ApiKey(crate::models::ApiKeyData {
            api_key: key.to_owned(),
            api_secret: None,
            token,
            permissions: vec![],
            expires_at: expiry,
        })
    };
    let item = service
        .create_credential(
            owner.id,
            "Key".into(),
            CredentialType::ApiKey,
            SecurityLevel::Medium,
            &data("old", None, None),
        )
        .await
        .unwrap();
    assert!(service.standalone_api_key(other.id, item.id).await.is_err());
    assert_eq!(
        service.standalone_api_key(owner.id, item.id).await.unwrap(),
        "old"
    );
    service
        .update_credential_data(&item.id, &data("new", None, None))
        .await
        .unwrap();
    assert!(!service
        .credential_repo
        .touch_if_current(&item)
        .await
        .unwrap());
    assert_eq!(
        service.standalone_api_key(owner.id, item.id).await.unwrap(),
        "new"
    );
    for rejected in [
        data("bundled", Some("token".into()), None),
        data("expired", None, Some(chrono::Utc::now())),
    ] {
        service
            .update_credential_data(&item.id, &rejected)
            .await
            .unwrap();
        assert!(service.standalone_api_key(owner.id, item.id).await.is_err());
    }
    let login = seed_credential(&service, owner.id, "Login", CredentialType::Password).await;
    service.set_active_identity(other.id).await.unwrap();
    assert!(service.local_fill_credential(&login.id).await.is_err());
    service.set_active_identity(owner.id).await.unwrap();
    let checked = service.local_fill_credential(&login.id).await.unwrap();
    service.local_fill_data(&checked).await.unwrap();
    service.set_active_identity(other.id).await.unwrap();
    assert!(service.local_fill_data(&checked).await.is_err());
    let current = service.get_credential(&item.id).await.unwrap().unwrap();
    sqlx::query("UPDATE identities SET is_active = 0 WHERE id = ?")
        .bind(owner.id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    assert!(service
        .update_credential_data_if_version(
            &current.id,
            &current.updated_at,
            &data("revoked", None, None)
        )
        .await
        .is_err());
}

/// The resource-level gate on secret disclosure is built from the actual
/// row (identity + type): a token scoped to another identity is refused
/// before any decryption or access-time side effect, a token in scope gets
/// the secret, an agent principal (sign-only) cannot read at all, and a
/// locked shared row refuses the local session's disclosure with no new
/// `credential_decrypted` audit row.
#[tokio::test]
async fn secret_disclosure_matches_the_real_resource_and_refuses_out_of_scope() {
    use crate::authz::{AuthzContext, AuthzPrincipal};

    let (mut service, db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Scope A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Scope B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity_a.id,
            "Scoped Secret".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "the-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    let token_scoped_to = |ids: Vec<Uuid>| AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: ids,
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };

    // In-scope token reads the secret through the same gate.
    let data = service
        .get_credential_data_as(
            &token_scoped_to(vec![identity_a.id]),
            AuthzContext::CONNECT,
            &cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("in-scope token read must pass: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "the-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Out-of-scope token: Forbidden before decryption — no access stamp.
    let err = service
        .get_credential_data_as(
            &token_scoped_to(vec![identity_b.id]),
            AuthzContext::CONNECT,
            &cred.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("outside token scope")),
        "{err}"
    );
    let (stamps,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM credentials WHERE id = ? AND last_accessed IS NOT NULL",
    )
    .bind(cred.id.to_string())
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        stamps, 1,
        "only the in-scope read may stamp last_accessed_at"
    );

    // Agent principals are sign-only: reading a credential payload is
    // refused even though the row exists and the vault is unlocked.
    let agent = AuthzPrincipal::AgentKey {
        credential_id: Uuid::new_v4(),
        identity_id: identity_a.id,
    };
    let err = service
        .get_credential_data_as(&agent, AuthzContext::AGENT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::Forbidden(_))
        ),
        "{err}"
    );

    // Local session secret edits run through the same row-matched gate.
    let new_data = CredentialData::Password(PasswordCredentialData {
        password: "edited".to_string(),
        email: None,
        security_questions: vec![],
    });
    service
        .update_credential_data_as(
            &token_scoped_to(vec![identity_b.id]),
            AuthzContext::CONNECT,
            &cred.id,
            &new_data,
        )
        .await
        .unwrap_err();
    let unchanged = service
        .get_credential_data(&cred.id)
        .await
        .unwrap()
        .unwrap();
    match unchanged {
        CredentialData::Password(p) => assert_eq!(
            p.password, "the-secret",
            "a refused edit must not touch the payload"
        ),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Locked shared row: the local session's disclosure is refused before
    // decryption and leaves no new `credential_decrypted` audit row.
    let (decrypted_before,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_decrypted'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    service.lock().await;
    let err = service.get_credential_data(&cred.id).await.unwrap_err();
    // The process-local lock reports before the shared row's VaultLocked;
    // either shape is a locked refusal before disclosure.
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::VaultLocked(_)) | Some(PersonaError::AuthenticationFailed(_))
        ),
        "{err}"
    );
    let (decrypted_after,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_decrypted'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        decrypted_before, decrypted_after,
        "a refused disclosure must not audit as decrypted"
    );
}

#[tokio::test]
async fn copy_is_a_distinct_ruling_from_reveal_and_both_faces_gate_through_it() {
    use crate::authz::{authorize, AuthzAction, AuthzContext, AuthzPrincipal, AuthzResource};

    // Ruling level: copy is decidable and separable from read — local
    // allowed (v1 parity), tokens never (copy is not a remote verb), agent
    // keys sign-only.
    let resource = AuthzResource::Credential {
        identity_id: Uuid::new_v4(),
        credential_type: CredentialType::Password,
    };
    for ctx in [AuthzContext::LOCAL, AuthzContext::CONNECT] {
        let d = authorize(
            &AuthzPrincipal::LocalSession,
            &resource,
            AuthzAction::Copy,
            &ctx,
        );
        assert!(matches!(d, crate::authz::AuthzDecision::Allowed), "{d:?}");
    }
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![],
            item_types: vec![],
            verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        },
    };
    let d = authorize(&token, &resource, AuthzAction::Copy, &AuthzContext::CONNECT);
    assert!(
        matches!(&d, crate::authz::AuthzDecision::Denied { reason } if reason.contains("not grantable")),
        "{d:?}"
    );
    let agent = AuthzPrincipal::AgentKey {
        credential_id: Uuid::new_v4(),
        identity_id: Uuid::new_v4(),
    };
    let d = authorize(&agent, &resource, AuthzAction::Copy, &AuthzContext::AGENT);
    assert!(
        matches!(d, crate::authz::AuthzDecision::Denied { .. }),
        "{d:?}"
    );
    // The separability pin: identical inputs, only the action differs —
    // read allowed where copy is denied. A "reveal but do not copy" policy
    // is expressible because these are two different decisions.
    let d_read = authorize(&token, &resource, AuthzAction::Read, &AuthzContext::CONNECT);
    assert!(matches!(d_read, crate::authz::AuthzDecision::Allowed));

    // Service level: the shared copy gate judges the row-matched target and
    // copies through it decrypt (and audit) like any disclosure.
    let (mut service, db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Copy A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Copy B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity_a.id,
            "Copy Target".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "copy-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // Unknown id: clean NotFound, no existence oracle via a lock bypass.
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &Uuid::new_v4(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::NotFound(_))
        ),
        "{err}"
    );

    // Local session copies: the gate passes and disclosure works. The
    // target is a High (Sensitive-tier) credential, so the V1-SEC-003
    // window applies — the caller presents a fresh copy verification first.
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    let data = service
        .copy_credential_data_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, &cred.id)
        .await
        .unwrap_or_else(|e| panic!("local copy must pass: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "copy-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Tokens can never take the copy path, even fully in scope.
    let token_all = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_b.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .copy_credential_data_as(&token_all, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );

    // Locked vault: the local copy is refused at the stateful gate and no
    // extra `credential_decrypted` audit row appears.
    let (decrypted_before,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_decrypted'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    service.lock().await;
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &cred.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::VaultLocked(_)) | Some(PersonaError::AuthenticationFailed(_))
        ),
        "{err}"
    );
    let (decrypted_after,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_decrypted'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        decrypted_before, decrypted_after,
        "no decrypt behind a refusal"
    );
}

#[tokio::test]
async fn fill_gate_judges_use_on_the_row_matched_target_for_both_faces() {
    use crate::authz::{AuthzContext, AuthzPrincipal};

    let (mut service, db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Fill A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Fill B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity_a.id,
            "Fill Target".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "fill-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // Local session (both the bridge and the desktop fill adjudicate as
    // local): the gate passes on an unlocked vault. The target is High
    // (Sensitive tier) — the V1-SEC-003 window applies, so the caller
    // presents a fresh fill verification first.
    service
        .record_operation_verification(crate::authz::AuthzAction::Use)
        .await;
    service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("local fill gate must pass: {e}"));

    // Unknown id: clean NotFound, no side channel.
    let err = service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &Uuid::new_v4(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::NotFound(_))
        ),
        "{err}"
    );

    // A Use-granted token in scope passes — unlike copy, fill IS a connect
    // verb, so the ruling judges the resource scope, not the verb.
    let token_a = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_a.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Use],
        },
    };
    service
        .ensure_credential_fill_allowed_as(&token_a, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_or_else(|e| panic!("in-scope use-granted token fill must pass: {e}"));

    // Out-of-scope token: resource-level refusal naming the scope.
    let token_b = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_b.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Use],
        },
    };
    let err = service
        .ensure_credential_fill_allowed_as(&token_b, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("outside token scope")),
        "{err}"
    );

    // Agent keys are sign-only: no fill.
    let agent = AuthzPrincipal::AgentKey {
        credential_id: cred.id,
        identity_id: identity_a.id,
    };
    let err = service
        .ensure_credential_fill_allowed_as(&agent, AuthzContext::AGENT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::Forbidden(_))
        ),
        "{err}"
    );

    // A revoked/archived credential cannot keep being used through a stale
    // reference, even when the principal would otherwise be in scope.
    sqlx::query("UPDATE credentials SET is_active = 0 WHERE id = ?")
        .bind(cred.id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    assert!(
        service
            .get_credential_data(&cred.id)
            .await
            .unwrap()
            .is_none(),
        "inactive credential payload must not be revealed"
    );
    let copy_err = service
        .ensure_credential_copy_allowed_as(&token_a, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            copy_err.downcast_ref::<PersonaError>(),
            Some(PersonaError::NotFound(_))
        ),
        "inactive credential must not be copied: {copy_err}"
    );
    let err = service
        .ensure_credential_fill_allowed_as(&token_a, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::NotFound(_))
        ),
        "inactive credential must be indistinguishable from a missing credential: {err}"
    );

    // Locked vault: the local fill is refused at the stateful gate.
    service.lock().await;
    let err = service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &cred.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::VaultLocked(_)) | Some(PersonaError::AuthenticationFailed(_))
        ),
        "{err}"
    );
}
