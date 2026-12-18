//! Command-layer integration tests — `credential_secret` family.
//!
//! Extracted from the former single-file `command_layer_tests` (LAY-001).
//! Shared fixtures live in `mod.rs`; each file pulls them in via `use super::*`.

use super::*;

#[tokio::test]
async fn reveal_credential_secret_round_trip_and_unknown_field() {
    let (app, identity_id) = app_with_identity().await;
    let resp = create_credential(
        password_credential_request(&identity_id),
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    let cred = resp.data.expect("credential created");

    // The password reveals after decryption.
    let resp = reveal_credential_secret(
        RevealSecretRequest {
            credential_id: cred.id.clone(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let reveal = resp.data.expect("reveal returned");
    assert_eq!(reveal.field, "password");
    assert_eq!(reveal.value, "s3cret-password");

    // Unknown fields are rejected with a clear message.
    let resp = reveal_credential_secret(
        RevealSecretRequest {
            credential_id: cred.id.clone(),
            field: "not_a_field".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success, "unknown field must not reveal");
}
/// Full field x type matrix for `extract_secret_field` (pure function, no service needed).
#[test]
fn extract_secret_field_type_matrix() {
    use persona_core::models::credential::{
        ApiKeyData, CryptoWalletData, PasswordCredentialData, SecurityQuestion, SshKeyData,
    };

    // Password: plaintext password + security questions JSON serialization; cross-type fields rejected.
    let password = CredentialData::Password(PasswordCredentialData {
        password: "pw-1".to_string(),
        email: None,
        security_questions: vec![SecurityQuestion {
            question: "pet?".to_string(),
            answer: "cat".to_string(),
        }],
    });
    assert_eq!(extract_secret_field(&password, "password").unwrap(), "pw-1");
    let questions = extract_secret_field(&password, "security_questions").unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&questions).unwrap();
    assert_eq!(parsed[0]["question"], "pet?");
    assert_eq!(parsed[0]["answer"], "cat");
    assert!(extract_secret_field(&password, "ssh_private_key").is_err());

    // CryptoWallet: private key/mnemonic optional, readable error when missing.
    let wallet = |mnemonic: Option<&str>, key: Option<&str>| {
        CredentialData::CryptoWallet(CryptoWalletData {
            wallet_type: "hd".to_string(),
            mnemonic_phrase: mnemonic.map(str::to_string),
            private_key: key.map(str::to_string),
            public_key: "pub".to_string(),
            address: "addr".to_string(),
            network: "Ethereum".to_string(),
            bip39_passphrase: None,
            item_password_hash: None,
            item_password_hint: None,
        })
    };
    assert_eq!(
        extract_secret_field(&wallet(Some("m words"), Some("0xk")), "wallet_private_key").unwrap(),
        "0xk"
    );
    assert_eq!(
        extract_secret_field(&wallet(Some("m words"), None), "wallet_mnemonic").unwrap(),
        "m words"
    );
    assert_eq!(
        extract_secret_field(&wallet(None, None), "wallet_private_key").unwrap_err(),
        "This wallet has no stored private key"
    );
    assert_eq!(
        extract_secret_field(&wallet(None, None), "wallet_mnemonic").unwrap_err(),
        "This wallet has no stored mnemonic phrase"
    );
    assert!(extract_secret_field(&wallet(None, None), "api_key").is_err());

    // SshKey: private key required; passphrase optional.
    let ssh = |passphrase: Option<&str>| {
        CredentialData::SshKey(SshKeyData {
            private_key: "-----BEGIN OPENSSH PRIVATE KEY-----".to_string(),
            public_key: "ssh-ed25519 AAA".to_string(),
            key_type: "ed25519".to_string(),
            passphrase: passphrase.map(str::to_string),
        })
    };
    assert!(extract_secret_field(&ssh(None), "ssh_private_key")
        .unwrap()
        .starts_with("-----BEGIN"));
    assert_eq!(
        extract_secret_field(&ssh(Some("pp")), "ssh_passphrase").unwrap(),
        "pp"
    );
    assert_eq!(
        extract_secret_field(&ssh(None), "ssh_passphrase").unwrap_err(),
        "This SSH key has no stored passphrase"
    );

    // ApiKey: secret and token optional.
    let api = |secret: Option<&str>, token: Option<&str>| {
        CredentialData::ApiKey(ApiKeyData {
            api_key: "AK123".to_string(),
            api_secret: secret.map(str::to_string),
            token: token.map(str::to_string),
            permissions: vec![],
            expires_at: None,
        })
    };
    assert_eq!(
        extract_secret_field(&api(None, None), "api_key").unwrap(),
        "AK123"
    );
    assert_eq!(
        extract_secret_field(&api(Some("sec"), None), "api_secret").unwrap(),
        "sec"
    );
    assert_eq!(
        extract_secret_field(&api(None, Some("tok")), "token").unwrap(),
        "tok"
    );
    assert_eq!(
        extract_secret_field(&api(None, None), "api_secret").unwrap_err(),
        "This API credential has no stored secret"
    );
    assert_eq!(
        extract_secret_field(&api(None, None), "token").unwrap_err(),
        "This API credential has no stored token"
    );

    // Raw: must decode as UTF-8.
    let raw_utf8 = CredentialData::Raw("plain-bytes".as_bytes().to_vec());
    assert_eq!(
        extract_secret_field(&raw_utf8, "raw_data").unwrap(),
        "plain-bytes"
    );
    let raw_binary = CredentialData::Raw(vec![0xff, 0xfe, 0x00]);
    assert_eq!(
        extract_secret_field(&raw_binary, "raw_data").unwrap_err(),
        "Raw data is not valid UTF-8"
    );

    // Unknown field names are always rejected.
    assert_eq!(
        extract_secret_field(&password, "nonexistent").unwrap_err(),
        "Field 'nonexistent' is not available for this credential type"
    );
}
/// Error paths for the reveal command + a successful reveal for an ApiKey
/// credential (covers the conversion and serialization chain of
/// `CredentialDataRequest::ApiKey`).
#[tokio::test]
async fn reveal_secret_paths_and_api_key_round_trip() {
    let app = mock_app();

    // Not initialized: missing-service branch.
    let resp = reveal_credential_secret(
        RevealSecretRequest {
            credential_id: uuid::Uuid::new_v4().to_string(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));

    let (app, identity_id) = app_with_identity().await;

    // A bad UUID is rejected before the service is even obtained.
    let resp = reveal_credential_secret(
        RevealSecretRequest {
            credential_id: "not-a-uuid".to_string(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Invalid UUID format"));

    // ApiKey credential: create -> reveal api_key hits the success arm.
    let mut req = password_credential_request(&identity_id);
    req.name = "Service API".to_string();
    req.credential_type = "ApiKey".to_string();
    req.credential_data = CredentialDataRequest::ApiKey {
        api_key: "AKIA-example".to_string(),
        api_secret: Some("shhh".to_string()),
        token: None,
        permissions: vec!["read".to_string()],
        expires_at: None,
    };
    let resp = create_credential(req, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let api_cred = resp.data.expect("api credential created");

    let resp = reveal_credential_secret(
        RevealSecretRequest {
            credential_id: api_cred.id.clone(),
            field: "api_key".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let revealed = resp.data.expect("secret revealed");
    assert_eq!(revealed.field, "api_key");
    assert_eq!(revealed.value, "AKIA-example");

    // Type mismatch: asking for the password field on an ApiKey credential.
    let resp = reveal_credential_secret(
        RevealSecretRequest {
            credential_id: api_cred.id.clone(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success);
    assert!(resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("not available for this credential type"));

    // A credential id that does not exist.
    let resp = reveal_credential_secret(
        RevealSecretRequest {
            credential_id: uuid::Uuid::new_v4().to_string(),
            field: "api_key".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Credential not found"));
}
/// `credential_data_to_json` covers the serialization arm of every credential
/// type and verifies that the sensitive fields (password, private key,
/// mnemonic, API secret, full card number) never appear in the JSON.
#[test]
fn credential_data_to_json_type_matrix_and_redaction() {
    use persona_core::models::credential::{
        ApiKeyData, BankCardData, CryptoWalletData, PasswordCredentialData, SecurityQuestion,
        ServerConfigData, SshKeyData, TwoFactorData,
    };

    let password = CredentialData::Password(PasswordCredentialData {
        password: "plain-secret".to_string(),
        email: Some("a@b.c".to_string()),
        security_questions: vec![SecurityQuestion {
            question: "q".to_string(),
            answer: "a".to_string(),
        }],
    });
    let json = credential_data_to_json(&password);
    assert_eq!(json["type"], "Password");
    assert_eq!(json["email"], "a@b.c");
    // Layered contract: the login password is primary UI view data (carried
    // directly by get_credential_data), while higher-tier sensitive material such
    // as wallet private keys, SSH private keys, API secrets, and TOTP seeds never
    // enters the serialized payload and can only come via reveal_credential_secret.
    assert_eq!(json["password"], "plain-secret");

    let wallet = CredentialData::CryptoWallet(CryptoWalletData {
        wallet_type: "hd".to_string(),
        mnemonic_phrase: Some("never leak".to_string()),
        private_key: Some("never leak".to_string()),
        public_key: "pub".to_string(),
        address: "addr".to_string(),
        network: "Ethereum".to_string(),
        bip39_passphrase: Some("tungsten".to_string()),
        item_password_hash: Some("phc-hash".to_string()),
        item_password_hint: None,
    });
    let json = credential_data_to_json(&wallet);
    assert_eq!(json["type"], "CryptoWallet");
    assert_eq!(json["address"], "addr");
    assert!(
        !json.to_string().contains("never leak"),
        "wallet secret leaked: {json}"
    );

    let ssh = CredentialData::SshKey(SshKeyData {
        private_key: "PRIVATE".to_string(),
        public_key: "ssh-ed25519 AAA".to_string(),
        key_type: "ed25519".to_string(),
        passphrase: Some("pp".to_string()),
    });
    let json = credential_data_to_json(&ssh);
    assert_eq!(json["type"], "SshKey");
    assert_eq!(json["key_type"], "ed25519");
    assert!(!json.to_string().contains("PRIVATE"));

    let api = CredentialData::ApiKey(ApiKeyData {
        api_key: "AKIA-leak".to_string(),
        api_secret: Some("SECRET-leak".to_string()),
        token: Some("TOKEN-leak".to_string()),
        permissions: vec!["read".to_string()],
        expires_at: None,
    });
    let json = credential_data_to_json(&api);
    assert_eq!(json["type"], "ApiKey");
    assert_eq!(json["permissions"][0], "read");
    assert!(!json.to_string().contains("leak"));

    let card = CredentialData::BankCard(BankCardData {
        card_number: "4111 1111 1111 1234".to_string(),
        cardholder_name: "Cred Holder".to_string(),
        expiry_date: "12/30".to_string(),
        cvv: "999".to_string(),
        bank_name: "Example Bank".to_string(),
        card_type: "visa".to_string(),
    });
    let json = credential_data_to_json(&card);
    assert_eq!(json["type"], "BankCard");
    assert_eq!(json["last4"], "1234");
    assert!(
        !json.to_string().contains("4111"),
        "full PAN leaked: {json}"
    );
    assert!(!json.to_string().contains("999"));

    let server = CredentialData::ServerConfig(ServerConfigData {
        hostname: "web01".to_string(),
        ip_address: Some("10.0.0.5".to_string()),
        port: 22,
        protocol: "ssh".to_string(),
        username: "deploy".to_string(),
        password: Some("SERVER-leak".to_string()),
        ssh_key_id: None,
        additional_config: HashMap::new(),
    });
    let json = credential_data_to_json(&server);
    assert_eq!(json["type"], "ServerConfig");
    assert_eq!(json["port"], 22);
    assert!(!json.to_string().contains("SERVER-leak"));

    let totp = CredentialData::TwoFactor(TwoFactorData {
        secret_key: "TOTP-leak".to_string(),
        issuer: "GitHub".to_string(),
        account_name: "alice@example.com".to_string(),
        algorithm: "SHA1".to_string(),
        digits: 6,
        hotp: None,
        initial_counter: None,
        period: 30,
    });
    let json = credential_data_to_json(&totp);
    assert_eq!(json["type"], "TwoFactor");
    assert_eq!(json["issuer"], "GitHub");
    assert!(!json.to_string().contains("TOTP-leak"));

    let json = credential_data_to_json(&CredentialData::Raw(vec![1, 2, 3]));
    assert_eq!(json["type"], "Raw");
    assert_eq!(json["message"], "Binary data");
}
/// The remaining conversion arms of `CredentialDataRequest::to_credential_data`:
/// CryptoWallet / SshKey / Raw, plus ApiKey expires_at RFC3339 parsing.
#[test]
fn credential_data_request_conversion_extras() {
    let wallet = CredentialDataRequest::CryptoWallet {
        wallet_type: "hd".to_string(),
        mnemonic_phrase: Some("words".to_string()),
        private_key: Some("0xk".to_string()),
        public_key: "pub".to_string(),
        address: "addr".to_string(),
        network: "Ethereum".to_string(),
        bip39_passphrase: None,
    };
    match wallet.to_credential_data(None).unwrap() {
        CredentialData::CryptoWallet(w) => {
            assert_eq!(w.mnemonic_phrase.as_deref(), Some("words"));
            assert_eq!(w.private_key.as_deref(), Some("0xk"));
        }
        other => panic!("wrong variant: {other:?}"),
    }

    let ssh = CredentialDataRequest::SshKey {
        private_key: "PRIVATE".to_string(),
        public_key: "pub".to_string(),
        key_type: "ed25519".to_string(),
        passphrase: Some("pp".to_string()),
    };
    match ssh.to_credential_data(None).unwrap() {
        CredentialData::SshKey(k) => assert_eq!(k.passphrase.as_deref(), Some("pp")),
        other => panic!("wrong variant: {other:?}"),
    }

    let api = CredentialDataRequest::ApiKey {
        api_key: "AK".to_string(),
        api_secret: None,
        token: None,
        permissions: vec![],
        expires_at: Some("2030-01-01T00:00:00Z".to_string()),
    };
    match api.to_credential_data(None).unwrap() {
        CredentialData::ApiKey(a) => assert!(a.expires_at.is_some(), "rfc3339 parsed"),
        other => panic!("wrong variant: {other:?}"),
    }

    let raw = CredentialDataRequest::Raw {
        data: vec![9, 9, 9],
    };
    match raw.to_credential_data(None).unwrap() {
        CredentialData::Raw(bytes) => assert_eq!(bytes, vec![9, 9, 9]),
        other => panic!("wrong variant: {other:?}"),
    }
}

#[tokio::test]
async fn copy_credential_secret_gates_before_disclosure_and_returns_the_value() {
    let (app, identity_id) = app_with_identity().await;
    let resp = create_credential(
        password_credential_request(&identity_id),
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    let cred = resp.data.expect("credential created");

    // The helper fixture is High = Sensitive tier: with no verification on
    // record the copy gate demands re-auth first — and yields no value.
    let resp = copy_credential_secret(
        RevealSecretRequest {
            credential_id: cred.id.clone(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error_code.as_deref(), Some("REAUTH_REQUIRED"));
    assert!(resp.data.is_none(), "denied copy returns no value");

    // Re-authenticate for the copy operation (V1-SEC-003): reauth_verify
    // records the fresh grant, and the retried gate passes — the value
    // comes back for the frontend clipboard write.
    let resp = reauth_verify(
        ReauthRequest {
            action: Some("copy".to_string()),
            master_password: "correct-horse".to_string(),
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = copy_credential_secret(
        RevealSecretRequest {
            credential_id: cred.id.clone(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let copied = resp.data.expect("copy returned");
    assert_eq!(copied.field, "password");
    assert_eq!(copied.value, "s3cret-password");

    // Unknown fields are rejected after the gate, same shape as reveal.
    let resp = copy_credential_secret(
        RevealSecretRequest {
            credential_id: cred.id.clone(),
            field: "not_a_field".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success, "unknown field must not copy");

    // Unknown credential: NotFound, not a silent success.
    let resp = copy_credential_secret(
        RevealSecretRequest {
            credential_id: uuid::Uuid::new_v4().to_string(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success, "unknown credential must not copy");
}

/// The root-secret independent unlock (`V1-SEC-005`): a Critical-tier
/// credential refuses disclosure until the re-auth edge lifts the layer —
/// the refusal rides the same REAUTH_REQUIRED code, and the verification
/// (no action grant needed: the root tier carries no re-auth window)
/// lets the retry through.
#[tokio::test]
async fn critical_credential_copy_demands_the_independent_root_verification() {
    let (app, identity_id) = app_with_identity().await;
    let mut request = password_credential_request(&identity_id);
    request.security_level = "Critical".to_string();
    let resp = create_credential(request, app.state::<AppState>())
        .await
        .unwrap();
    let cred = resp.data.expect("credential created");

    // The open session alone cannot reach the material: no value.
    let resp = copy_credential_secret(
        RevealSecretRequest {
            credential_id: cred.id.clone(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error_code.as_deref(), Some("REAUTH_REQUIRED"));
    assert!(resp.data.is_none(), "sealed copy returns no value");

    // The independent verification lifts the layer (reauth_verify records
    // it; the main login path never does).
    let resp = reauth_verify(
        ReauthRequest {
            action: None,
            master_password: "correct-horse".to_string(),
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);

    // The retry passes and the value comes back.
    let resp = copy_credential_secret(
        RevealSecretRequest {
            credential_id: cred.id.clone(),
            field: "password".to_string(),
            item_password: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let copied = resp.data.expect("copy returned");
    assert_eq!(copied.value, "s3cret-password");
}

/// `V1-AUDIT-003`: a rejected verification attempt is its own audit
/// outcome — a denied re-auth row correlated to the action the request was
/// re-authorizing (the same label the later accepted grant carries).
#[tokio::test]
async fn rejected_reauth_records_a_denied_row_for_the_named_action() {
    let app = mock_app();
    init_service_ok(&app, "correct-horse").await;

    let resp = reauth_verify(
        ReauthRequest {
            action: Some("copy".to_string()),
            master_password: "wrong-password".to_string(),
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success, "a wrong password must not grant");
    assert_eq!(resp.error.as_deref(), Some("Invalid master password"));

    let state = app.state::<AppState>();
    let logs = state
        .service
        .lock()
        .await
        .as_ref()
        .unwrap()
        .query_audit_logs(persona_core::AuditLogQuery {
            action: Some(persona_core::AuditAction::AuthzReauthDenied),
            ..Default::default()
        })
        .await
        .expect("audit query");
    assert_eq!(logs.len(), 1, "exactly one denial row: {logs:?}");
    assert!(!logs[0].success);
    assert_eq!(logs[0].principal.as_deref(), Some("local_session"));
    assert_eq!(
        logs[0].metadata.get("action").map(String::as_str),
        Some("copy"),
        "correlated to the original action"
    );
    assert!(logs[0]
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("invalid master password")));
}

#[test]
fn template_secrets_require_explicit_field_reveal() {
    let data = CredentialDataRequest::Template {
        category: "Database".into(),
        values: [
            ("engine".into(), "Redis".into()),
            ("host".into(), "localhost".into()),
            ("password".into(), "hidden-value".into()),
        ]
        .into(),
    }
    .to_credential_data(None)
    .unwrap();
    let public = credential_data_to_json(&data);
    assert_eq!(public["host"], "localhost");
    assert!(!public.to_string().contains("hidden-value"));
    assert!(extract_secret_field(&data, "raw_data").is_err());
    assert_eq!(
        extract_secret_field(&data, "template:password").unwrap(),
        "hidden-value"
    );
}
