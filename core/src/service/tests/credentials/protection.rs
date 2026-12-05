use super::*;

#[tokio::test]
async fn normal_tier_protection_config_bites_at_the_gates_while_the_ruling_stays_sovereign() {
    use crate::authz::{ProtectionTier, TierProtectionPolicy};

    // Mapping: the SEC-001 documented tiers, executable.
    assert_eq!(
        ProtectionTier::for_level(&SecurityLevel::Low),
        ProtectionTier::Normal
    );
    assert_eq!(
        ProtectionTier::for_level(&SecurityLevel::Medium),
        ProtectionTier::Normal
    );
    assert_eq!(
        ProtectionTier::for_level(&SecurityLevel::High),
        ProtectionTier::Sensitive
    );
    assert_eq!(
        ProtectionTier::for_level(&SecurityLevel::Critical),
        ProtectionTier::RootSecret
    );
    assert_eq!(ProtectionTier::Normal.label(), "normal");

    let (service, _db) = connect_fixture().await;
    let identity = service
        .create_identity("Sec Normal".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let normal_cred = service
        .create_credential(
            identity.id,
            "Normal Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::Medium,
            &CredentialData::Password(PasswordCredentialData {
                password: "normal-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // v1 default: uniform — copy and fill pass for a normal-tier credential.
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("default policy must grant copy: {e}"));
    service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("default policy must grant fill: {e}"));

    // The protection config bites: denying copy for the Normal tier refuses
    // the clipboard surface while the ruling stays untouched — a token
    // in-scope for read still cannot copy (it never could), and a local
    // reveal still works (the policy denies COPY, not the credential).
    service.configure_tier_protection(
        ProtectionTier::Normal,
        TierProtectionPolicy {
            allow_copy: false,
            allow_fill: true,
            allow_export: true,
            reauth_window_secs: None,
        },
    );
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("copy is not granted for normal credentials")),
        "{err}"
    );
    // Fill unaffected by the copy denial.
    service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("fill must stay granted: {e}"));
    // Reveal (Read) unaffected: the disclosure path carries no tier knob.
    let data = service
        .get_credential_data(&normal_cred.id)
        .await
        .unwrap_or_else(|e| panic!("reveal must stay granted: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "normal-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Reset restores the uniform baseline.
    service.reset_tier_protection(ProtectionTier::Normal);
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("reset must restore copy: {e}"));

    // Ungranted operations stay refused for the normal tier regardless of
    // its policy: the ruling is sovereign over the principal dimension.
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .copy_credential_data_as(&token, AuthzContext::CONNECT, &normal_cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    let agent = AuthzPrincipal::AgentKey {
        credential_id: normal_cred.id,
        identity_id: identity.id,
    };
    let err = service
        .ensure_credential_fill_allowed_as(&agent, AuthzContext::AGENT, &normal_cred.id)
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

#[tokio::test]
async fn sensitive_tier_operations_demand_a_fresh_operation_scoped_verification() {
    use crate::authz::TierProtectionPolicy;

    // The shipped default: only the Sensitive tier carries a window, and it
    // matches the auto-lock sensitive timeout posture (five minutes).
    let (mut service, _db) = connect_fixture().await;
    assert_eq!(
        TierProtectionPolicy::for_tier(ProtectionTier::Normal).reauth_window_secs,
        None
    );
    assert_eq!(
        TierProtectionPolicy::for_tier(ProtectionTier::Sensitive).reauth_window_secs,
        Some(crate::authz::DEFAULT_SENSITIVE_REAUTH_WINDOW_SECS)
    );
    assert_eq!(
        service.tier_protection_policy(ProtectionTier::Sensitive),
        TierProtectionPolicy::for_tier(ProtectionTier::Sensitive)
    );

    let identity = service
        .create_identity("Sec Sensitive".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let sensitive = service
        .create_credential(
            identity.id,
            "Sensitive Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "sensitive-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // Expired (never granted) verification: both gated operations return
    // the re-auth requirement, not a denial — the caller can fulfill it.
    for (action, err) in [
        (
            "copy",
            service
                .ensure_credential_copy_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &sensitive.id,
                )
                .await
                .expect_err("copy without a verification must demand re-auth"),
        ),
        // The message carries the ruling label ("use"), not the surface name.
        (
            "use",
            service
                .ensure_credential_fill_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &sensitive.id,
                )
                .await
                .expect_err("fill without a verification must demand re-auth"),
        ),
    ] {
        assert!(
            matches!(
                err.downcast_ref::<PersonaError>(),
                Some(PersonaError::ReauthRequired(msg))
                    if msg.contains(action) && msg.contains("sensitive credentials")
            ),
            "{action}: {err}"
        );
    }

    // A fresh verification satisfies exactly the agreed operation: copy
    // passes (value leaves the vault), fill still demands its own grant.
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    let data = service
        .copy_credential_data_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_or_else(|e| panic!("fresh copy verification must pass: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "sensitive-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }
    let err = service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::ReauthRequired(_))
        ),
        "{err}"
    );

    // Remote faces keep their plain rulings — the window never bites there:
    // an in-scope Use token fills without any verification.
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Use],
        },
    };
    service
        .ensure_credential_fill_allowed_as(&token, AuthzContext::CONNECT, &sensitive.id)
        .await
        .unwrap_or_else(|e| panic!("token fill keeps its plain ruling: {e}"));

    // Time window: a fresh grant passes inside the window, expires out of
    // it, and only for the agreed action. One second keeps the test honest
    // without slowing the suite meaningfully.
    service.configure_tier_protection(
        ProtectionTier::Sensitive,
        TierProtectionPolicy {
            allow_copy: true,
            allow_fill: true,
            allow_export: true,
            reauth_window_secs: Some(1),
        },
    );
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_or_else(|e| panic!("inside the window must pass: {e}"));
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::ReauthRequired(_))
        ),
        "{err}"
    );

    // A lock sweeps the ledger: record a fresh verification, lock, then
    // re-unlock — no verification survives the sweep.
    service.lock().await;
    let salt = service.generate_salt();
    service.unlock("test_password", &salt).unwrap();
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    service.lock().await;
    let salt = service.generate_salt();
    service.unlock("test_password", &salt).unwrap();
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::ReauthRequired(_))
        ),
        "lock must sweep verifications: {err}"
    );
}

/// The plaintext-export tier knob (`V1-SEC-004`): denying export for the
/// Sensitive tier refuses the plaintext export face of a High credential
/// with the policy reason, while the same credential's legitimate use
/// (reveal, copy) stays open and the ruling layer stays untouched. The
/// default baseline keeps the face open, and unattended principals keep
/// failing closed on the Export ruling itself.
#[tokio::test]
async fn export_tier_knob_refuses_the_plaintext_face_while_legit_use_stays_open() {
    use crate::authz::{ProtectionTier, TierProtectionPolicy};

    let (service, _db) = connect_fixture().await;
    let identity = service
        .create_identity("Sec Export".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity.id,
            "High Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "export-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // v1 default: the plaintext export face stays open for Sensitive — the
    // local gate passes (the Export ruling lands as InteractionRequired
    // under the local context and is fulfilled at the calling edge).
    service
        .ensure_credential_export_allowed(&cred.id)
        .await
        .unwrap_or_else(|e| panic!("default policy must grant export: {e}"));

    // Unattended faces keep failing closed on the Export ruling: a
    // read-scope token cannot take the plaintext face even with the knob
    // granted (the verb is not grantable to connect tokens).
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .ensure_credential_export_allowed_as(&token, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );

    // The config bites: denying export for the Sensitive tier refuses the
    // face with the policy reason, before any decryption.
    service.configure_tier_protection(
        ProtectionTier::Sensitive,
        TierProtectionPolicy {
            allow_copy: true,
            allow_fill: true,
            allow_export: false,
            reauth_window_secs: Some(crate::authz::DEFAULT_SENSITIVE_REAUTH_WINDOW_SECS),
        },
    );
    let err = service
        .ensure_credential_export_allowed(&cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("export is not granted for sensitive credentials")),
        "{err}"
    );

    // The policy denies EXPORT, not the credential: the same row's
    // legitimate use keeps working.
    let data = service
        .get_credential_data(&cred.id)
        .await
        .unwrap_or_else(|e| panic!("reveal must stay granted: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "export-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("copy must stay granted: {e}"));

    // Reset restores the uniform baseline.
    service.reset_tier_protection(ProtectionTier::Sensitive);
    service
        .ensure_credential_export_allowed(&cred.id)
        .await
        .unwrap_or_else(|e| panic!("reset must restore export: {e}"));
}
