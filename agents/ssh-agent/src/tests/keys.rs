use super::*;

#[test]
fn load_test_key_from_env_covers_all_paths() {
    let _guard = env_lock();
    clear_test_key_env();
    let mut agent = Agent::default();

    // No env var -> no key, no error.
    assert!(!agent.load_test_key_from_env().unwrap());
    assert!(agent.keys.is_empty());

    // Malformed base64 -> error.
    std::env::set_var("PERSONA_AGENT_TEST_KEY_SEED", "!!!not base64!!!");
    assert!(agent.load_test_key_from_env().is_err());

    // Wrong size payload -> error.
    std::env::set_var("PERSONA_AGENT_TEST_KEY_SEED", BASE64.encode(b"short"));
    assert!(agent.load_test_key_from_env().is_err());

    // Valid 32-byte seed -> key loaded with optional comment override.
    let seed = [7u8; 32];
    std::env::set_var("PERSONA_AGENT_TEST_KEY_SEED", BASE64.encode(seed));
    assert!(agent.load_test_key_from_env().unwrap());
    assert_eq!(agent.keys.len(), 1);
    assert_eq!(agent.keys[0].comment, "Test Key");
    assert_eq!(key_seed(&agent.keys[0]), seed);

    std::env::set_var("PERSONA_AGENT_TEST_KEY_COMMENT", "custom comment");
    assert!(agent.load_test_key_from_env().unwrap());
    assert_eq!(agent.keys.len(), 2);
    assert_eq!(agent.keys[1].comment, "custom comment");

    clear_test_key_env();
}

#[tokio::test]
async fn load_keys_from_persona_test_env_override_short_circuits() {
    let _guard = env_lock();
    clear_test_key_env();
    let seed = [11u8; 32];
    std::env::set_var("PERSONA_AGENT_TEST_KEY_SEED", BASE64.encode(seed));

    let mut agent = Agent::default();
    let bogus_path = PathBuf::from("/nonexistent/dir/identities.db");
    agent.load_keys_from_persona(&bogus_path).await.unwrap();
    assert_eq!(agent.keys.len(), 1);
    assert_eq!(key_seed(&agent.keys[0]), seed);

    clear_test_key_env();
}

#[tokio::test]
async fn load_keys_from_persona_missing_db_parent_errors() {
    let _guard = env_lock();
    clear_test_key_env();

    let dir = tempfile::tempdir().unwrap();
    // Parent directory does not exist -> Database::from_file cannot create it.
    let db_path = dir.path().join("no-such-dir").join("identities.db");
    let mut agent = Agent::default();
    assert!(agent.load_keys_from_persona(&db_path).await.is_err());
}

#[tokio::test]
async fn load_keys_from_persona_loads_valid_ssh_credential() {
    let _guard = env_lock();
    clear_test_key_env();
    std::env::set_var("PERSONA_MASTER_PASSWORD", "master-pin");

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("identities.db");
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();
    let mut service = persona_core::PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    let identity = service
        .create_identity(
            "agent-test".to_string(),
            persona_core::models::IdentityType::Personal,
        )
        .await
        .unwrap();

    let seed = [21u8; 32];
    let (pub_line, pub_blob) = openssh_pub_line(seed);
    let cred = service
        .create_credential(
            identity.id,
            "my ssh key".to_string(),
            persona_core::models::CredentialType::SshKey,
            persona_core::models::SecurityLevel::High,
            &ssh_credential_data(seed, &pub_line),
        )
        .await
        .unwrap();

    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    assert_eq!(agent.keys.len(), 1);
    let loaded = &agent.keys[0];
    assert_eq!(loaded.comment, "my ssh key");
    assert_eq!(key_seed(loaded), seed);
    assert_eq!(loaded.public_blob, pub_blob);
    assert_eq!(loaded.identity_id, identity.id);
    assert_eq!(loaded.credential_id, cred.id);
}

#[tokio::test]
async fn cached_ssh_key_is_hidden_and_signing_refused_after_credential_deactivation() {
    let _guard = env_lock();
    clear_test_key_env();
    std::env::set_var("PERSONA_MASTER_PASSWORD", "master-pin");

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("revoked-key.db");
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();
    let mut service = persona_core::PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    let identity_id = seed_identity_ssh_key(&mut service, "revocation-test", [61u8; 32]).await;
    let credential_id = service
        .get_credentials_for_identity(&identity_id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .id;

    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    assert_eq!(agent.keys.len(), 1);

    let mut credential = service
        .get_credential(&credential_id)
        .await
        .unwrap()
        .unwrap();
    credential.is_active = false;
    service.update_credential(&credential).await.unwrap();

    let identities = agent.identities_answer().await.unwrap();
    assert_eq!(
        u32::from_be_bytes(identities[5..9].try_into().unwrap()),
        0,
        "a deactivated vault key must no longer be advertised"
    );
    let payload = sign_payload_for(&agent.keys[0], b"must not sign");
    let response = agent.sign_response(&payload).await.unwrap();
    assert_eq!(
        response[4], 5,
        "a deactivated cached key must be denied even if requested directly"
    );

    credential.is_active = true;
    service.update_credential(&credential).await.unwrap();
    let mut identity = service.get_identity(&identity_id).await.unwrap().unwrap();
    identity.is_active = false;
    service.update_identity(&identity).await.unwrap();
    let identities = agent.identities_answer().await.unwrap();
    assert_eq!(
        u32::from_be_bytes(identities[5..9].try_into().unwrap()),
        0,
        "a cached key must not outlive its owning identity"
    );
    let response = agent.sign_response(&payload).await.unwrap();
    assert_eq!(response[4], 5);

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

#[tokio::test]
async fn ssh_agent_enforces_bound_identity_and_target() {
    let _guard = env_lock();
    clear_test_key_env();
    std::env::remove_var("PERSONA_AGENT_TARGET_HOST");
    std::env::remove_var("PERSONA_AGENT_TARGET_HOST_HINT");
    std::env::remove_var("SSH_CONNECTION");
    let (key, _) = make_ed25519_key("bound key");
    let (host_key, _) = make_ed25519_key("github host key");
    let host_signer = ed25519_dalek::SigningKey::from_bytes(&key_seed(&host_key));
    use ed25519_dalek::Signer;
    let session_id = b"github.example test session".to_vec();
    let host_signature = host_signer.sign(&session_id);
    let mut signature_blob = Vec::new();
    write_ssh_string(&mut signature_blob, b"ssh-ed25519").unwrap();
    write_ssh_string(&mut signature_blob, &host_signature.to_bytes()).unwrap();
    let session = crate::protocol::SessionBinding {
        host_key: host_key.public_blob.clone(),
        session_id: session_id.clone(),
        is_forwarding: false,
    };
    let mut signed_data = Vec::new();
    write_ssh_string(&mut signed_data, &session_id).unwrap();
    signed_data.push(50); // SSH_MSG_USERAUTH_REQUEST
    write_ssh_string(&mut signed_data, b"git").unwrap();
    write_ssh_string(&mut signed_data, b"ssh-connection").unwrap();
    write_ssh_string(&mut signed_data, b"publickey-hostbound-v00@openssh.com").unwrap();
    signed_data.push(1);
    write_ssh_string(&mut signed_data, b"ssh-ed25519").unwrap();
    write_ssh_string(&mut signed_data, &key.public_blob).unwrap();
    write_ssh_string(&mut signed_data, &host_key.public_blob).unwrap();
    let sign_payload = sign_payload_for(&key, &signed_data);

    let known_hosts = tempfile::tempdir().unwrap();
    let known_hosts_file = known_hosts.path().join("known_hosts");
    std::fs::write(
        &known_hosts_file,
        format!(
            "github.com ssh-ed25519 {}\n",
            BASE64.encode(&host_key.public_blob)
        ),
    )
    .unwrap();
    std::env::set_var("PERSONA_KNOWN_HOSTS_FILE", &known_hosts_file);
    let mut policy = policy::SigningPolicy::default();
    policy.key_bindings.insert(
        key.credential_id.to_string(),
        policy::SshKeyBinding {
            identity_id: key.identity_id.to_string(),
            target_host: "github.com".to_string(),
        },
    );
    let mut agent = make_test_agent(vec![key.clone()]);
    agent.policy = Arc::new(Mutex::new(PolicyEnforcer::new(policy)));

    let identities = agent.identities_answer().await.unwrap();
    assert_eq!(u32::from_be_bytes(identities[5..9].try_into().unwrap()), 1);

    // A same-process environment hint must never authorize a bound key.
    std::env::set_var("PERSONA_AGENT_TARGET_HOST", "github.com");
    assert_eq!(agent.sign_response(&sign_payload).await.unwrap()[4], 5);
    let response = agent
        .sign_response_with_session(&sign_payload, Some(&session))
        .await
        .unwrap();
    assert_eq!(
        response[4], 14,
        "verified host-bound destination should sign"
    );

    let wrong_host = crate::protocol::SessionBinding {
        host_key: host_key.public_blob.clone(),
        session_id: b"different exchange hash".to_vec(),
        is_forwarding: false,
    };
    assert_eq!(
        agent
            .sign_response_with_session(&sign_payload, Some(&wrong_host))
            .await
            .unwrap()[4],
        5,
        "request session id must match the verified host binding"
    );
    let forwarding = crate::protocol::SessionBinding {
        is_forwarding: true,
        ..session.clone()
    };
    assert_eq!(
        agent
            .sign_response_with_session(&sign_payload, Some(&forwarding))
            .await
            .unwrap()[4],
        5,
        "target-bound key must not authorize forwarded agent use"
    );

    let mut changed_binding = policy::SigningPolicy::default();
    changed_binding.key_bindings.insert(
        key.credential_id.to_string(),
        policy::SshKeyBinding {
            identity_id: uuid::Uuid::new_v4().to_string(),
            target_host: "github.com".to_string(),
        },
    );
    agent.policy = Arc::new(Mutex::new(PolicyEnforcer::new(changed_binding)));
    let identities = agent.identities_answer().await.unwrap();
    assert_eq!(
        u32::from_be_bytes(identities[5..9].try_into().unwrap()),
        0,
        "the public key must not be advertised for a different identity binding"
    );

    std::env::remove_var("PERSONA_AGENT_TARGET_HOST");
    std::env::remove_var("PERSONA_KNOWN_HOSTS_FILE");
}

#[tokio::test]
async fn load_keys_from_persona_identity_filter_loads_only_matching_identity() {
    let _guard = env_lock();
    clear_test_key_env();
    std::env::set_var("PERSONA_MASTER_PASSWORD", "master-pin");

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("identities.db");
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();
    let mut service = persona_core::PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    let a = seed_identity_ssh_key(&mut service, "agent-a", [51u8; 32]).await;
    let b = seed_identity_ssh_key(&mut service, "agent-b", [52u8; 32]).await;

    std::env::set_var("PERSONA_AGENT_IDENTITY", "agent-b");
    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    std::env::remove_var("PERSONA_AGENT_IDENTITY");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    assert_eq!(
        agent.keys.len(),
        1,
        "only the filtered identity's key loads"
    );
    assert_eq!(agent.keys[0].identity_id, b);
    assert_ne!(agent.keys[0].identity_id, a);
    assert_eq!(key_seed(&agent.keys[0]), [52u8; 32]);
}

#[tokio::test]
async fn load_keys_from_persona_identity_filter_unknown_name_loads_nothing() {
    let _guard = env_lock();
    clear_test_key_env();
    std::env::set_var("PERSONA_MASTER_PASSWORD", "master-pin");

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("identities.db");
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();
    let mut service = persona_core::PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    seed_identity_ssh_key(&mut service, "agent-a", [53u8; 32]).await;

    // A filter mismatch means no keys are loaded (fail-closed), never a
    // fallback to the full load.
    std::env::set_var("PERSONA_AGENT_IDENTITY", "ghost");
    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    std::env::remove_var("PERSONA_AGENT_IDENTITY");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    assert!(agent.keys.is_empty());
}

#[tokio::test]
async fn load_keys_from_persona_skips_invalid_seed_and_pubkey() {
    let _guard = env_lock();
    clear_test_key_env();
    std::env::set_var("PERSONA_MASTER_PASSWORD", "master-pin");

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("identities.db");
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();
    let mut service = persona_core::PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    let identity = service
        .create_identity(
            "agent-test".to_string(),
            persona_core::models::IdentityType::Personal,
        )
        .await
        .unwrap();

    // Bad seed size (not 32 bytes) — neither seed nor PEM → skipped.
    let bad_seed = persona_core::models::CredentialData::SshKey(persona_core::models::SshKeyData {
        private_key: BASE64.encode(b"too short"),
        public_key: "ssh-ed25519 AAAA".to_string(),
        key_type: "ed25519".to_string(),
        passphrase: None,
    });
    service
        .create_credential(
            identity.id,
            "bad seed".to_string(),
            persona_core::models::CredentialType::SshKey,
            persona_core::models::SecurityLevel::High,
            &bad_seed,
        )
        .await
        .unwrap();

    // Malformed public key text with a valid private key: the agent
    // rebuilds the public blob from the private key so the key stays usable.
    let bad_pub = persona_core::models::CredentialData::SshKey(persona_core::models::SshKeyData {
        private_key: BASE64.encode([32u8; 32]),
        public_key: "not-a-valid-key-line".to_string(),
        key_type: "ed25519".to_string(),
        passphrase: None,
    });
    service
        .create_credential(
            identity.id,
            "bad pubkey".to_string(),
            persona_core::models::CredentialType::SshKey,
            persona_core::models::SecurityLevel::High,
            &bad_pub,
        )
        .await
        .unwrap();

    // A valid one to prove loading still works after skips.
    let seed = [41u8; 32];
    let (pub_line, _) = openssh_pub_line(seed);
    service
        .create_credential(
            identity.id,
            "good".to_string(),
            persona_core::models::CredentialType::SshKey,
            persona_core::models::SecurityLevel::High,
            &ssh_credential_data(seed, &pub_line),
        )
        .await
        .unwrap();

    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    assert_eq!(agent.keys.len(), 2, "bad seed skipped; bad pubkey rebuilt");
    // Load order is not guaranteed to match insertion order, so locate the
    // entry by name
    let rebuilt = agent
        .keys
        .iter()
        .find(|k| k.comment == "bad pubkey")
        .expect("bad pubkey credential rebuilt from its private key");
    assert_eq!(
        public_key_algorithm(&rebuilt.public_blob).as_deref(),
        Some("ssh-ed25519"),
        "rebuilt blob carries the right algorithm"
    );
    let good = agent
        .keys
        .iter()
        .find(|k| k.comment == "good")
        .expect("valid credential loads");
    assert_eq!(key_seed(good), seed);
}

#[tokio::test]
async fn load_keys_from_persona_locked_vault_loads_nothing() {
    let _guard = env_lock();
    clear_test_key_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("identities.db");
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();
    let mut service = persona_core::PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();

    // Vault has users but no PERSONA_MASTER_PASSWORD: fail closed, no keys.
    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    assert!(agent.keys.is_empty());

    // Wrong password also loads nothing.
    std::env::set_var("PERSONA_MASTER_PASSWORD", "wrong-pin");
    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    assert!(agent.keys.is_empty());
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

// ------------------------------------------------------------------
// sign_response policy branches
// ------------------------------------------------------------------

#[tokio::test]
async fn load_keys_from_persona_locked_vault_and_mismatched_type() {
    let _guard = env_lock();
    clear_test_key_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("identities.db");
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();
    let mut service = persona_core::PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    let identity = service
        .create_identity(
            "locked-vault".to_string(),
            persona_core::models::IdentityType::Personal,
        )
        .await
        .unwrap();

    // A vault with users but no PERSONA_MASTER_PASSWORD loads nothing.
    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    assert!(agent.keys.is_empty());

    // An unlocked vault with a credential typed SshKey whose payload is
    // not SSH key material is skipped as well.
    std::env::set_var("PERSONA_MASTER_PASSWORD", "master-pin");
    let mismatched = persona_core::models::CredentialData::Password(
        persona_core::models::PasswordCredentialData {
            password: "not-an-ssh-key".to_string(),
            email: None,
            security_questions: vec![],
        },
    );
    service
        .create_credential(
            identity.id,
            "mismatched".to_string(),
            persona_core::models::CredentialType::SshKey,
            persona_core::models::SecurityLevel::High,
            &mismatched,
        )
        .await
        .unwrap();

    agent.load_keys_from_persona(&db_path).await.unwrap();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    assert!(agent.keys.is_empty());
}

// ------------------------------------------------------------------
// OpenSSH PEM entries (imported keys): load + sign per algorithm
