use super::*;

/// The root-secret independent unlock (`V1-SEC-005`): Critical-tier
/// material stays sealed in an open session — reveal/copy/fill/export all
/// refuse for every principal until the independent verification, the
/// main login path never lifts the layer, and a full vault lock sweeps it.
#[tokio::test]
async fn root_secret_tier_stays_sealed_until_the_independent_verification() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Root Secret".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let critical = service
        .create_credential(
            identity.id,
            "Critical Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::Critical,
            &CredentialData::Password(PasswordCredentialData {
                password: "root-of-all".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();
    let high = service
        .create_credential(
            identity.id,
            "High Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "high-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // An open vault session alone cannot reach the material: every
    // plaintext face refuses with the independent-verification reason.
    for (face, err) in [
        (
            "reveal",
            service.get_credential_data(&critical.id).await.unwrap_err(),
        ),
        (
            "copy",
            service
                .ensure_credential_copy_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &critical.id,
                )
                .await
                .unwrap_err(),
        ),
        (
            "fill",
            service
                .ensure_credential_fill_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &critical.id,
                )
                .await
                .unwrap_err(),
        ),
        (
            "export",
            service
                .ensure_credential_export_allowed(&critical.id)
                .await
                .unwrap_err(),
        ),
    ] {
        assert!(
            matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::RootSecretLocked(msg)) if msg.contains("independent root-secret verification")),
            "{face} must refuse on the sealed root-secret layer: {err}"
        );
    }

    // Fail-closed for every principal: a read-scope token cannot bypass
    // through the automation face either.
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .get_credential_data_as(&token, AuthzContext::CONNECT, &critical.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::RootSecretLocked(_))
        ),
        "{err}"
    );

    // The sensitive tier is untouched by the root layer.
    let data = service
        .get_credential_data(&high.id)
        .await
        .unwrap_or_else(|e| panic!("sensitive tier must stay open: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "high-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    // A wrong password verifies nothing: the layer stays sealed.
    service.unlock_root_secrets("wrong-pin").await.unwrap_err();
    assert!(
        service.get_credential_data(&critical.id).await.is_err(),
        "a failed verification must not lift the layer"
    );

    // The independent verification lifts the layer and the faces open.
    service
        .unlock_root_secrets("master-pin")
        .await
        .unwrap_or_else(|e| panic!("independent verification must lift the layer: {e}"));
    let data = service
        .get_credential_data(&critical.id)
        .await
        .unwrap_or_else(|e| panic!("reveal must open after the verification: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "root-of-all"),
        other => panic!("unexpected payload: {other:?}"),
    }
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &critical.id,
        )
        .await
        .unwrap_or_else(|e| panic!("copy must open after the verification: {e}"));
    service
        .ensure_credential_export_allowed(&critical.id)
        .await
        .unwrap_or_else(|e| panic!("export must open after the verification: {e}"));

    // The explicit re-lock edge re-seals.
    service.lock_root_secrets();
    assert!(
        service.get_credential_data(&critical.id).await.is_err(),
        "the re-lock edge must re-seal the material"
    );

    // The MAIN login path never lifts the layer: a fresh authentication
    // re-arms the session but the material stays sealed.
    service
        .authenticate_user("master-pin")
        .await
        .unwrap_or_else(|e| panic!("re-login must succeed: {e}"));
    assert!(!service.root_secrets_unlocked());
    assert!(
        matches!(
            service
                .get_credential_data(&critical.id)
                .await
                .unwrap_err()
                .downcast_ref::<PersonaError>(),
            Some(PersonaError::RootSecretLocked(_))
        ),
        "an ordinary vault session cannot unlock root-secret material"
    );

    // A full lock sweeps the layer: after re-unlock the material stays
    // sealed until the independent verification happens again.
    service
        .unlock_root_secrets("master-pin")
        .await
        .unwrap_or_else(|e| panic!("verification must lift the layer: {e}"));
    assert!(service.root_secrets_unlocked());
    service.lock().await;
    service
        .authenticate_user("master-pin")
        .await
        .unwrap_or_else(|e| panic!("re-unlock must succeed: {e}"));
    assert!(!service.root_secrets_unlocked());
    assert!(
        service.get_credential_data(&critical.id).await.is_err(),
        "after re-lock the material stays refused until the next verification"
    );
}
