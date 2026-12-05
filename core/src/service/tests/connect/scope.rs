use super::*;

#[tokio::test]
async fn connect_data_plane_filters_by_scope() {
    let (service, _db) = connect_fixture().await;
    let id_a = service
        .create_identity("A".into(), IdentityType::Personal)
        .await
        .unwrap();
    let id_b = service
        .create_identity("B".into(), IdentityType::Personal)
        .await
        .unwrap();

    let pwd = CredentialData::Password(PasswordCredentialData {
        password: "p1".into(),
        email: None,
        security_questions: vec![],
    });
    let card = CredentialData::BankCard(crate::models::credential::BankCardData {
        card_number: "4111 1111 1111 1111".into(),
        cardholder_name: "ALICE SMITH".into(),
        expiry_date: "12/29".into(),
        cvv: "123".into(),
        bank_name: "Example Bank".into(),
        card_type: "visa".into(),
    });
    let totp_data = CredentialData::TwoFactor(crate::models::credential::TwoFactorData {
        secret_key: "JBSWY3DPEHPK3PXP".into(),
        issuer: "Example".into(),
        account_name: "alice".into(),
        algorithm: "SHA1".into(),
        digits: 6,
        hotp: None,
        initial_counter: None,
        period: 30,
    });

    let cred_a = service
        .create_credential(
            id_a.id,
            "A login".into(),
            CredentialType::Password,
            SecurityLevel::High,
            &pwd,
        )
        .await
        .unwrap();
    let cred_b = service
        .create_credential(
            id_b.id,
            "B card".into(),
            CredentialType::BankCard,
            SecurityLevel::High,
            &card,
        )
        .await
        .unwrap();
    let cred_totp = service
        .create_credential(
            id_a.id,
            "A totp".into(),
            CredentialType::TwoFactor,
            SecurityLevel::Medium,
            &totp_data,
        )
        .await
        .unwrap();

    // Full scope: all identities/items visible
    let all = connect_read_scope();
    assert_eq!(
        service
            .connect_list_identities(&token_of(&all))
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        service
            .connect_list_items(&token_of(&all), None, None, None)
            .await
            .unwrap()
            .len(),
        3
    );

    // identities limited to [A]: B's items are invisible; an explicit identity=B parameter -> empty list (anti-probing)
    let only_a = ConnectTokenScope {
        identities: vec![id_a.id],
        ..connect_read_scope()
    };
    assert_eq!(
        service
            .connect_list_identities(&token_of(&only_a))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        service
            .connect_list_items(&token_of(&only_a), None, None, None)
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(service
        .connect_list_items(&token_of(&only_a), Some(id_b.id), None, None)
        .await
        .unwrap()
        .is_empty());

    // item_types limited to Password: cards and TOTP are not listed
    let pwd_only = ConnectTokenScope {
        item_types: vec![ConnectItemType::Password],
        ..connect_read_scope()
    };
    let items = service
        .connect_list_items(&token_of(&pwd_only), None, None, None)
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, cred_a.id);

    // Single read: out-of-scope and nonexistent are the same-shape None
    assert!(service
        .connect_get_item_data(&token_of(&only_a), &cred_b.id)
        .await
        .unwrap()
        .is_none());
    assert!(service
        .connect_get_item_data(&token_of(&all), &Uuid::new_v4())
        .await
        .unwrap()
        .is_none());
    let (cred, data) = service
        .connect_get_item_data(&token_of(&all), &cred_a.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cred.id, cred_a.id);
    assert!(matches!(data, CredentialData::Password(_)));

    // TOTP: a TwoFactor item yields a code, a password item yields None
    let code = service
        .connect_totp(&token_of(&all), &cred_totp.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code.code.len(), 6);
    assert!(service
        .connect_totp(&token_of(&all), &cred_a.id)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn connect_hides_archived_items_and_gates_when_locked() {
    let (mut service, _db) = connect_fixture().await;
    let identity = service
        .create_identity("A".into(), IdentityType::Personal)
        .await
        .unwrap();
    let pwd = CredentialData::Password(PasswordCredentialData {
        password: "p1".into(),
        email: None,
        security_questions: vec![],
    });
    let cred = service
        .create_credential(
            identity.id,
            "login".into(),
            CredentialType::Password,
            SecurityLevel::High,
            &pwd,
        )
        .await
        .unwrap();
    let all = connect_read_scope();
    assert!(service
        .connect_get_item_data(&token_of(&all), &cred.id)
        .await
        .unwrap()
        .is_some());

    // After archiving, the item is invisible to the Connect data plane
    let mut archived = service.get_credential(&cred.id).await.unwrap().unwrap();
    archived.is_active = false;
    service.update_credential(&archived).await.unwrap();
    assert!(service
        .connect_get_item_data(&token_of(&all), &cred.id)
        .await
        .unwrap()
        .is_none());
    let items = service
        .connect_list_items(&token_of(&all), None, None, None)
        .await
        .unwrap();
    assert!(items.iter().all(|c| c.id != cred.id));

    // When locked, both data plane and admin surface follow the 503 semantics (VaultLocked)
    service.lock().await;
    let err = service
        .connect_get_item_data(&token_of(&all), &cred.id)
        .await
        .unwrap_err();
    assert_vault_locked(err);
    assert_vault_locked(
        service
            .connect_list_items(&token_of(&all), None, None, None)
            .await
            .unwrap_err(),
    );
    // authenticate itself has no lock gate: DR-4's 503 is intercepted by the host layer before auth,
    // and core-level token validation only reads the connect_tokens table (no decryption involved).
    assert!(service
        .connect_authenticate("pconn_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .await
        .unwrap()
        .is_none());
}

/// Label defence arm of create_connect_token: blank after trimming and longer than 128 chars are always rejected.
#[tokio::test]
async fn connect_token_label_boundaries_are_rejected() {
    let (service, _db) = connect_fixture().await;

    let blank = service
        .create_connect_token("   ".into(), connect_read_scope(), None, None)
        .await
        .unwrap_err();
    assert!(blank.to_string().contains("1..=128"), "{blank}");

    let long = service
        .create_connect_token("x".repeat(129), connect_read_scope(), None, None)
        .await
        .unwrap_err();
    assert!(long.to_string().contains("1..=128"), "{long}");
}

/// A scope without the Read verb: all four read endpoints return empty results (uniform shape, no existence leakage).
#[tokio::test]
async fn connect_endpoints_without_read_verb_return_empty() {
    let (service, _db) = connect_fixture().await;
    let no_read = ConnectTokenScope {
        identities: vec![],
        item_types: vec![],
        verbs: vec![],
    };

    assert!(service
        .connect_list_identities(&token_of(&no_read))
        .await
        .unwrap()
        .is_empty());
    assert!(service
        .connect_list_items(&token_of(&no_read), None, None, None)
        .await
        .unwrap()
        .is_empty());
    assert!(service
        .connect_get_item_data(&token_of(&no_read), &Uuid::new_v4())
        .await
        .unwrap()
        .is_none());
    assert!(service
        .connect_totp(&token_of(&no_read), &Uuid::new_v4())
        .await
        .unwrap()
        .is_none());
}

/// use-verb token (batch 2): signing/code-generation grants carry no read ability -- a pure use
/// scope returns uniformly empty/None on the four data-plane endpoints; adding read to the same
/// scope makes them readable, proving the denial comes from the verb set and not the identity
/// or item-type dimension.
#[tokio::test]
async fn connect_use_verb_token_cannot_read_data_plane() {
    let (service, _db) = connect_fixture().await;
    let identity = service
        .create_identity("work".into(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity.id,
            "login".into(),
            CredentialType::Password,
            SecurityLevel::Medium,
            &CredentialData::Password(PasswordCredentialData {
                password: "pw".to_string(),
                email: None,
                security_questions: Vec::new(),
            }),
        )
        .await
        .unwrap();

    let use_only = ConnectTokenScope {
        identities: vec![identity.id],
        item_types: vec![],
        verbs: vec![ConnectVerb::Use],
    };
    assert!(
        use_only.validate().is_ok(),
        "use-only scope is a legal grant"
    );
    let token = token_of(&use_only);
    assert!(service
        .connect_list_identities(&token)
        .await
        .unwrap()
        .is_empty());
    assert!(service
        .connect_list_items(&token, None, None, None)
        .await
        .unwrap()
        .is_empty());
    assert!(service
        .connect_get_item_data(&token, &cred.id)
        .await
        .unwrap()
        .is_none());
    assert!(service
        .connect_totp(&token, &cred.id)
        .await
        .unwrap()
        .is_none());

    let read_use = ConnectTokenScope {
        verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        ..use_only.clone()
    };
    let full = token_of(&read_use);
    assert_eq!(
        service.connect_list_identities(&full).await.unwrap().len(),
        1
    );
    assert_eq!(
        service
            .connect_list_items(&full, None, None, None)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(service
        .connect_get_item_data(&full, &cred.id)
        .await
        .unwrap()
        .is_some());
}

/// scope/existence defence arms of connect_totp: an unknown id, an out-of-scope identity, and an
/// unauthorized Totp item type all return None (same shape as the list 404).
#[tokio::test]
async fn connect_totp_gates_unknown_identity_and_unscoped_type() {
    let (service, _db) = connect_fixture().await;
    let id_a = service
        .create_identity("A".into(), IdentityType::Personal)
        .await
        .unwrap();
    let totp_data = CredentialData::TwoFactor(crate::models::credential::TwoFactorData {
        secret_key: "JBSWY3DPEHPK3PXP".into(),
        issuer: "Example".into(),
        account_name: "alice".into(),
        algorithm: "SHA1".into(),
        digits: 6,
        hotp: None,
        initial_counter: None,
        period: 30,
    });
    let cred = service
        .create_credential(
            id_a.id,
            "A totp".into(),
            CredentialType::TwoFactor,
            SecurityLevel::Medium,
            &totp_data,
        )
        .await
        .unwrap();

    // Unknown id -> None
    assert!(service
        .connect_totp(&token_of(&connect_read_scope()), &Uuid::new_v4())
        .await
        .unwrap()
        .is_none());

    // Scope restricted to a different identity -> None (same anti-probing shape)
    let other_only = ConnectTokenScope {
        identities: vec![Uuid::new_v4()],
        ..connect_read_scope()
    };
    assert!(service
        .connect_totp(&token_of(&other_only), &cred.id)
        .await
        .unwrap()
        .is_none());

    // item_types not authorized for Totp -> None
    let no_totp = ConnectTokenScope {
        item_types: vec![ConnectItemType::Password],
        ..connect_read_scope()
    };
    assert!(service
        .connect_totp(&token_of(&no_totp), &cred.id)
        .await
        .unwrap()
        .is_none());
}

/// The item_type filter branch of list_items: an explicit item type only returns items of that type.
#[tokio::test]
async fn connect_list_items_filters_by_item_type() {
    let (service, _db) = connect_fixture().await;
    let id_a = service
        .create_identity("A".into(), IdentityType::Personal)
        .await
        .unwrap();
    let pwd = CredentialData::Password(PasswordCredentialData {
        password: "p1".into(),
        email: None,
        security_questions: vec![],
    });
    let card = CredentialData::BankCard(crate::models::credential::BankCardData {
        card_number: "4111 1111 1111 1111".into(),
        cardholder_name: "ALICE SMITH".into(),
        expiry_date: "12/29".into(),
        cvv: "123".into(),
        bank_name: "Example Bank".into(),
        card_type: "visa".into(),
    });
    service
        .create_credential(
            id_a.id,
            "A login".into(),
            CredentialType::Password,
            SecurityLevel::High,
            &pwd,
        )
        .await
        .unwrap();
    service
        .create_credential(
            id_a.id,
            "A card".into(),
            CredentialType::BankCard,
            SecurityLevel::High,
            &card,
        )
        .await
        .unwrap();

    let logins = service
        .connect_list_items(
            &token_of(&connect_read_scope()),
            None,
            Some(ConnectItemType::Password),
            None,
        )
        .await
        .unwrap();
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].credential_type, CredentialType::Password);
}

/// A3 (V1-SESSION-002 ruling, session-contract 裁决五): the Connect data
/// plane does NOT follow the workspace's active identity. A token's
/// authorization boundary is its own scope, fixed at creation; switching
/// the UI identity changes neither what an integration may read nor what
/// it may not — no silent inconsistency (S15).
#[tokio::test]
async fn connect_read_scope_is_independent_of_active_identity() {
    let (service, db) = connect_fixture().await;
    let id_x = service
        .create_identity("X".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let id_y = service
        .create_identity("Y".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred_x = seed_credential(&service, id_x.id, "OnX", CredentialType::Password).await;
    let cred_y = seed_credential(&service, id_y.id, "OnY", CredentialType::Password).await;

    // Workspace whose active identity is X (the UI-layer authority).
    let repo = WorkspaceRepository::new(db.clone());
    let mut ws = Workspace::new("/tmp/a3-ws", "A3".to_string());
    ws.switch_identity(id_x.id);
    repo.create(&ws).await.unwrap();

    // Token scoped to identity X only, and one scoped to both.
    let x_only = token_of(&ConnectTokenScope {
        identities: vec![id_x.id],
        verbs: vec![crate::connect::ConnectVerb::Read],
        item_types: vec![ConnectItemType::Password],
    });
    let both = token_of(&ConnectTokenScope {
        identities: vec![id_x.id, id_y.id],
        verbs: vec![crate::connect::ConnectVerb::Read],
        item_types: vec![ConnectItemType::Password],
    });

    // While X is active: x_only reads exactly X's item; both reads both.
    let listed = service
        .connect_list_items(&x_only, None, None, None)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, cred_x.id);
    let listed = service
        .connect_list_items(&both, None, None, None)
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);

    // Switch the active identity to Y through the real contract entry point
    // (V1-SESSION-009): the same write every host uses — workspace authority
    // + shared-row snapshot in one transaction, with the switch audited.
    service.set_active_identity(id_y.id).await.unwrap();
    let ws = repo
        .find_by_path("/tmp/a3-ws")
        .await
        .unwrap()
        .expect("workspace row survives the switch");
    assert_eq!(ws.active_identity_id, Some(id_y.id));
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.identity_id, Some(id_y.id.to_string()));

    // The switch changes nothing for Connect: x_only STILL reads exactly
    // X's item (its scope), never Y's — not through the list, not by id.
    let listed = service
        .connect_list_items(&x_only, None, None, None)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, cred_x.id);
    assert!(service
        .connect_get_item_data(&x_only, &cred_y.id)
        .await
        .unwrap()
        .is_none());
    let listed = service
        .connect_list_items(&both, None, None, None)
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);
}
