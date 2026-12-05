use super::*;

/// G1.5: the create-form path — CredentialDataRequest::GameToken goes through
/// the create_credential command into the db, and reads back as a GameToken
/// variant and produces a code (steam_guard).
#[tokio::test]
async fn create_credential_accepts_game_token_request() {
    let (app, identity_id) = app_with_identity().await;

    let mut req = password_credential_request(&identity_id);
    req.name = "Steam Guard (form)".to_string();
    req.credential_type = "TwoFactor".to_string();
    req.credential_data = CredentialDataRequest::GameToken {
        provider: "steam_guard".to_string(),
        secret_key: "MDEyMzQ1Njc4OWFiY2RlZmdoaWo=".to_string(),
        issuer: "Steam".to_string(),
        account_name: "player_one".to_string(),
        url: Some("https://store.steampowered.com".to_string()),
    };
    let resp = create_credential(req, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let cred = resp.data.expect("game token credential created");

    // Read back: the data is a GameToken variant (secret_key is never sent back in JSON).
    let resp = get_credential_data(cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp.data.expect("credential data returned");
    let data = data.expect("data is present");
    assert_eq!(data.credential_type, "GameToken");
    assert_eq!(data.data["provider"], "steam_guard");
    assert_eq!(data.data["issuer"], "Steam");
    assert_eq!(data.data["account_name"], "player_one");
    assert!(data.data.get("secret_key").is_none());

    // steam_guard code generation goes through the unified scheduler.
    let resp = get_totp_code(cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let code = resp.data.expect("game token code returned");
    assert_eq!(code.code.len(), 5);
    assert_eq!(code.period, 30);

    let resp = delete_credential(cred.id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
}

/// 1Password alignment batch A: the Secure Note create-form path —
/// CredentialDataRequest::SecureNote goes through create_credential into the db,
/// credential_type is a real SecureNote variant, and the body reads back
/// verbatim (a per-item key encryption round trip).
#[tokio::test]
async fn create_credential_accepts_secure_note_request() {
    let (app, identity_id) = app_with_identity().await;

    let mut req = password_credential_request(&identity_id);
    req.name = "Recovery codes (form)".to_string();
    req.credential_type = "SecureNote".to_string();
    req.credential_data = CredentialDataRequest::SecureNote {
        note: "1111-2222\n3333-4444".to_string(),
    };
    let resp = create_credential(req, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let cred = resp.data.expect("secure note created");

    // Read back: both the type label and the body are kept (multiline content is not collapsed).
    let resp = get_credential_data(cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp.data.expect("credential data returned");
    let data = data.expect("data is present");
    assert_eq!(data.credential_type, "SecureNote");
    assert_eq!(data.data["note"], "1111-2222\n3333-4444");

    // List read back: credential_type survives the db round trip without degrading to Custom.
    let resp = get_credentials_for_identity(identity_id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let creds = resp.data.expect("credentials returned");
    assert!(creds
        .iter()
        .any(|c| c.credential_type == "SecureNote" && c.name == "Recovery codes (form)"));

    let resp = delete_credential(cred.id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
}

/// 1Password alignment batch B: the Identity / Software License create-form
/// path — both CredentialDataRequest kinds go through create_credential into the
/// db, credential_type is a real variant, and the read-back fields are kept
/// verbatim (a per-item key encryption round trip) without degrading to Custom.
#[tokio::test]
async fn create_credential_accepts_identity_and_license_requests() {
    let (app, identity_id) = app_with_identity().await;

    // Identity: sensitive fields such as the document number are read back in full (get_credential_data goes through the sensitive gate).
    let mut req = password_credential_request(&identity_id);
    req.name = "Passport (main)".to_string();
    req.credential_type = "Identity".to_string();
    req.credential_data = CredentialDataRequest::Identity {
        first_name: "Alice".to_string(),
        last_name: "Zhang".to_string(),
        username: None,
        email: Some("alice@example.com".to_string()),
        phone: Some("+86 13800000000".to_string()),
        birthday: Some("1990-01-31".to_string()),
        address: Some("1 Main St\nBeijing".to_string()),
        id_number: Some("110101199001310011".to_string()),
        passport_number: Some("E12345678".to_string()),
        driver_license: None,
        tax_id: None,
        organization: Some("Example Inc".to_string()),
        job_title: Some("Engineer".to_string()),
    };
    let resp = create_credential(req, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let identity_cred = resp.data.expect("identity credential created");

    let resp = get_credential_data(identity_cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp.data.expect("credential data returned");
    let data = data.expect("data is present");
    assert_eq!(data.credential_type, "Identity");
    assert_eq!(data.data["first_name"], "Alice");
    assert_eq!(data.data["id_number"], "110101199001310011");
    assert_eq!(data.data["passport_number"], "E12345678");
    assert_eq!(data.data["address"], "1 Main St\nBeijing");
    assert_eq!(data.data["seats"], serde_json::Value::Null);

    // SoftwareLicense: license_key reads back and seats round trips as a number.
    let mut req = password_credential_request(&identity_id);
    req.name = "JetBrains All Products".to_string();
    req.credential_type = "SoftwareLicense".to_string();
    req.credential_data = CredentialDataRequest::SoftwareLicense {
        license_key: "AAAA-BBBB-CCCC-DDDD".to_string(),
        version: Some("2024.2".to_string()),
        publisher: Some("JetBrains".to_string()),
        purchase_date: Some("2024-05-01".to_string()),
        order_number: None,
        support_email: None,
        download_url: Some("https://example.com/dl".to_string()),
        seats: Some(3),
        valid_until: Some("2027-05-01".to_string()),
    };
    let resp = create_credential(req, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let license_cred = resp.data.expect("license credential created");

    let resp = get_credential_data(license_cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp.data.expect("credential data returned");
    let data = data.expect("data is present");
    assert_eq!(data.credential_type, "SoftwareLicense");
    assert_eq!(data.data["license_key"], "AAAA-BBBB-CCCC-DDDD");
    assert_eq!(data.data["seats"], serde_json::json!(3));
    assert_eq!(data.data["order_number"], serde_json::Value::Null);

    // List read back: both credential_type values survive the db round trip without degrading to Custom.
    let resp = get_credentials_for_identity(identity_id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let creds = resp.data.expect("credentials returned");
    assert!(creds
        .iter()
        .any(|c| c.credential_type == "Identity" && c.name == "Passport (main)"));
    assert!(creds
        .iter()
        .any(|c| c.credential_type == "SoftwareLicense" && c.name == "JetBrains All Products"));

    let resp = delete_credential(identity_cred.id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = delete_credential(license_cred.id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
}

/// The matrix of credential_type/security_level string arms of
/// create_credential, plus the normalization arms of url/username/notes/tags.
#[tokio::test]
async fn create_credential_type_and_security_level_matrix() {
    let (app, identity_id) = app_with_identity().await;

    let base = |name: &str, type_str: &str, level: &str| CreateCredentialRequest {
        identity_id: identity_id.clone(),
        name: name.to_string(),
        credential_type: type_str.to_string(),
        security_level: level.to_string(),
        url: Some("https://matrix.example".to_string()),
        username: Some("alice".to_string()),
        notes: Some("  kept  ".to_string()),
        tags: Some(vec!["a".to_string(), "  ".to_string(), "b".to_string()]),
        credential_data: CredentialDataRequest::Raw {
            data: vec![1, 2, 3],
        },
    };

    // The non-Password arms of credential_type (Password/TwoFactor already have test coverage).
    for type_str in [
        "CryptoWallet",
        "SshKey",
        "ApiKey",
        "BankCard",
        "GameAccount",
        "ServerConfig",
        "Certificate",
        "CustomStyle",
    ] {
        let resp = create_credential(
            base("Matrix", type_str, "Critical"),
            app.state::<AppState>(),
        )
        .await
        .unwrap();
        assert!(resp.success, "{type_str}: {:?}", resp.error);
        let cred = resp.data.expect("credential created");
        assert_eq!(cred.credential_type, type_str);
        assert_eq!(cred.security_level, "Critical");
        assert_eq!(cred.url.as_deref(), Some("https://matrix.example"));
        assert_eq!(cred.username.as_deref(), Some("alice"));
        assert_eq!(cred.notes.as_deref(), Some("kept"));
        assert_eq!(cred.tags, vec!["a".to_string(), "b".to_string()]);

        // The remaining arms of security_level + an unknown value falling back to Medium.
        for (level, expected) in [("High", "High"), ("Low", "Low"), ("Bogus", "Medium")] {
            let mut req = base("Levels", type_str, level);
            req.name = format!("Levels-{type_str}-{level}");
            let resp = create_credential(req, app.state::<AppState>())
                .await
                .unwrap();
            assert!(resp.success, "{type_str}/{level}: {:?}", resp.error);
            assert_eq!(resp.data.expect("credential").security_level, expected);
        }

        let resp = delete_credential(cred.id, app.state::<AppState>())
            .await
            .unwrap();
        assert!(resp.success, "{:?}", resp.error);
    }

    // A bad identity UUID also fails closed on get_credentials_for_identity.
    let resp = get_credentials_for_identity("not-a-uuid".to_string(), app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Invalid UUID format"));
}

/// get_credential_data emits the right type label for all 8 CredentialData
/// variants. BankCard/ServerConfig have no corresponding command-layer request
/// variant, so they are constructed via the service directly.
#[tokio::test]
async fn get_credential_data_returns_type_labels_for_all_variants() {
    use persona_core::models::credential::{BankCardData, ServerConfigData};

    let (app, identity_id) = app_with_identity().await;
    let identity_uuid = uuid::Uuid::parse_str(&identity_id).unwrap();

    // Build 6 of them through the command layer (Password/CryptoWallet/SshKey/ApiKey/TwoFactor/Raw).
    let request_for = |name: &str, data: CredentialDataRequest| CreateCredentialRequest {
        identity_id: identity_id.clone(),
        name: name.to_string(),
        credential_type: "Raw".to_string(),
        security_level: "Medium".to_string(),
        url: None,
        username: None,
        notes: None,
        tags: None,
        credential_data: data,
    };
    let mut ids: Vec<(String, String)> = Vec::new();
    let variants: Vec<(&str, CredentialDataRequest)> = vec![
        (
            "PW",
            CredentialDataRequest::Password {
                password: "s3cret".to_string(),
                email: None,
                security_questions: vec![],
            },
        ),
        (
            "CW",
            CredentialDataRequest::CryptoWallet {
                wallet_type: "hd".to_string(),
                mnemonic_phrase: None,
                private_key: None,
                public_key: "pub".to_string(),
                address: "0xabc".to_string(),
                network: "Ethereum".to_string(),
                bip39_passphrase: Some("tungsten".to_string()),
            },
        ),
        (
            "SSH",
            CredentialDataRequest::SshKey {
                private_key: "priv".to_string(),
                public_key: "pub".to_string(),
                key_type: "ed25519".to_string(),
                passphrase: None,
            },
        ),
        (
            "API",
            CredentialDataRequest::ApiKey {
                api_key: "key".to_string(),
                api_secret: None,
                token: None,
                permissions: vec![],
                expires_at: None,
            },
        ),
        (
            "TOTP",
            CredentialDataRequest::TwoFactor {
                secret_key: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
                issuer: "i".to_string(),
                account_name: "a".to_string(),
                algorithm: "SHA1".to_string(),
                digits: 6,
                period: 30,
                hotp: None,
                initial_counter: None,
            },
        ),
        ("RAW", CredentialDataRequest::Raw { data: vec![9] }),
    ];
    for (name, data) in variants {
        let resp = create_credential(request_for(name, data), app.state::<AppState>())
            .await
            .unwrap();
        assert!(resp.success, "{name}: {:?}", resp.error);
        ids.push((resp.data.expect("created").id, name.to_string()));
    }

    // BankCard/ServerConfig are built via the service directly (the command-layer request enum has neither of these).
    {
        let state = app.state::<AppState>();
        let guard = state.service.lock().await;
        let service = guard.as_ref().expect("service initialized");
        for data in [
            persona_core::models::credential::CredentialData::BankCard(BankCardData {
                card_number: "4111111111111111".to_string(),
                cardholder_name: "Alice".to_string(),
                expiry_date: "12/30".to_string(),
                cvv: "123".to_string(),
                bank_name: "Test Bank".to_string(),
                card_type: "visa".to_string(),
            }),
            persona_core::models::credential::CredentialData::ServerConfig(ServerConfigData {
                hostname: "server.example".to_string(),
                ip_address: None,
                port: 22,
                protocol: "ssh".to_string(),
                username: "root".to_string(),
                password: None,
                ssh_key_id: None,
                additional_config: std::collections::HashMap::new(),
            }),
        ] {
            let cred = service
                .create_credential(
                    identity_uuid,
                    format!("direct-{}", ids.len()),
                    persona_core::models::credential::CredentialType::Custom("Direct".into()),
                    persona_core::models::credential::SecurityLevel::Medium,
                    &data,
                )
                .await
                .unwrap();
            ids.push((cred.id.to_string(), "DIRECT".to_string()));
        }
    }

    // Read each one back: the type labels correspond one-to-one with the stored variants.
    for (id, _) in &ids {
        let resp = get_credential_data(id.clone(), app.state::<AppState>())
            .await
            .unwrap();
        assert!(resp.success, "{id}: {:?}", resp.error);
        let wrapper = resp.data.expect("data returned").expect("data present");
        assert!(
            [
                "Password",
                "CryptoWallet",
                "SshKey",
                "ApiKey",
                "TwoFactor",
                "Raw",
                "BankCard",
                "ServerConfig"
            ]
            .contains(&wrapper.credential_type.as_str()),
            "unexpected label {}",
            wrapper.credential_type
        );
    }
    // The labels of the 8 credentials together must cover all 8 kinds.
    let mut labels = std::collections::HashSet::new();
    for (id, _) in &ids {
        let resp = get_credential_data(id.clone(), app.state::<AppState>())
            .await
            .unwrap();
        labels.insert(resp.data.unwrap().unwrap().credential_type);
    }
    assert_eq!(labels.len(), 8, "all 8 variant labels covered: {labels:?}");

    // A bad UUID is still a format error.
    let resp = get_credential_data("nope".to_string(), app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Invalid UUID format"));
}
