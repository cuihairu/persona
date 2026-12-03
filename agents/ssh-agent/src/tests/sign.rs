use super::*;

#[tokio::test]
async fn sign_response_unknown_key_errors() {
    let agent = make_test_agent(vec![]);
    let (_, _) = make_ed25519_key("unused");
    // Blob for a key the agent does not hold.
    let seed = [3u8; 32];
    let (pub_line, blob) = openssh_pub_line(seed);
    let _ = pub_line;
    let payload = {
        let mut p = Vec::new();
        write_ssh_string(&mut p, &blob).unwrap();
        write_ssh_string(&mut p, b"data").unwrap();
        p.extend_from_slice(&0u32.to_be_bytes());
        p
    };
    let err = agent.sign_response(&payload).await.unwrap_err();
    assert!(err.to_string().contains("Key not found"));
}

#[tokio::test]
async fn sign_response_denied_by_deny_all_policy() {
    let _guard = env_lock();
    std::env::remove_var("PERSONA_AGENT_TARGET_HOST");

    let mut policy = policy::SigningPolicy::default();
    policy.global.deny_all = true;
    let (key, _) = make_ed25519_key("denied");
    let agent = agent_with_policy(
        vec![key.clone()],
        policy,
        stub_biometric(true, StubOutcome::Succeed(true)),
    );

    let pkt = agent
        .sign_response(&sign_payload_for(&key, b"data"))
        .await
        .unwrap();
    assert_eq!(pkt[4], 5u8, "failure packet");
}

#[tokio::test]
async fn sign_response_biometric_branches() {
    let _guard = env_lock();
    std::env::remove_var("PERSONA_AGENT_TARGET_HOST");

    for (name, outcome, expect_success) in [
        ("verified", StubOutcome::Succeed(true), true),
        ("rejected", StubOutcome::Succeed(false), false),
        (
            "error",
            StubOutcome::Fail("sensor unavailable".to_string()),
            false,
        ),
    ] {
        let mut policy = policy::SigningPolicy::default();
        let (key, verifying) = make_ed25519_key("biometric");
        policy.key_policies.insert(
            key.credential_id.to_string(),
            policy::KeyPolicy {
                require_biometric: true,
                ..Default::default()
            },
        );
        let agent = agent_with_policy(vec![key.clone()], policy, stub_biometric(true, outcome));

        let pkt = agent
            .sign_response(&sign_payload_for(&key, b"payload"))
            .await
            .unwrap();
        if expect_success {
            assert_eq!(pkt[4], 14u8, "{}: signature response", name);
            let mut slice: &[u8] = &pkt[5..];
            let sig_blob = read_ssh_string(&mut slice).unwrap();
            let mut s: &[u8] = &sig_blob;
            let _algo = read_ssh_string(&mut s).unwrap();
            let sig_bytes = read_ssh_string(&mut s).unwrap();
            let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
            verifying.verify_strict(b"payload", &sig).unwrap();
        } else {
            assert_eq!(pkt[4], 5u8, "{}: failure packet", name);
        }
    }
}

// ------------------------------------------------------------------
// handle_connection protocol branches
// ------------------------------------------------------------------

#[tokio::test]
async fn sign_response_biometric_unavailable_falls_back_to_approval() {
    let _guard = env_lock();
    std::env::remove_var("PERSONA_AGENT_TARGET_HOST");

    // Approval allows: the signature still succeeds through the fallback.
    let (key, verifying) = make_ed25519_key("biometric-fallback");
    let allow = Arc::new(RecordingApproval {
        allow: true,
        prompts: StdMutex::new(Vec::new()),
    });
    let agent = agent_with(
        key.clone(),
        biometric_policy_for(&key),
        allow.clone(),
        stub_biometric(false, StubOutcome::Succeed(true)),
    );
    let pkt = agent
        .sign_response(&sign_payload_for(&key, b"fallback-allow"))
        .await
        .unwrap();
    let sig = extract_signature(&pkt);
    let sig = ed25519_dalek::Signature::from_slice(&sig).unwrap();
    verifying.verify_strict(b"fallback-allow", &sig).unwrap();
    let prompts = allow.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].contains("Biometric unavailable"));

    // Approval denies: the request is refused without a signature.
    let deny = Arc::new(RecordingApproval {
        allow: false,
        prompts: StdMutex::new(Vec::new()),
    });
    let agent = agent_with(
        key.clone(),
        biometric_policy_for(&key),
        deny.clone(),
        stub_biometric(false, StubOutcome::Succeed(true)),
    );
    let pkt = agent
        .sign_response(&sign_payload_for(&key, b"fallback-deny"))
        .await
        .unwrap();
    assert_eq!(pkt[4], 5u8, "denied fallback must fail");
    assert_eq!(deny.prompts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn sign_response_require_confirm_without_hostname_prompts_generically() {
    let _guard = env_lock();
    for var in [
        "PERSONA_AGENT_TARGET_HOST",
        "PERSONA_AGENT_TARGET_HOST_HINT",
        "PERSONA_AGENT_SSH_DEST",
        "SSH_CONNECTION",
        "SSH_CLIENT",
        "PERSONA_AGENT_SSH_COMMAND",
        "SSH_ORIGINAL_COMMAND",
        "GIT_SSH_COMMAND",
    ] {
        std::env::remove_var(var);
    }

    let mut policy = policy::SigningPolicy::default();
    policy.global.require_confirm = true;
    let (key, _) = make_ed25519_key("confirm-no-host");
    let allow = Arc::new(RecordingApproval {
        allow: true,
        prompts: StdMutex::new(Vec::new()),
    });
    let agent = agent_with(
        key.clone(),
        policy,
        allow.clone(),
        stub_biometric(true, StubOutcome::Succeed(true)),
    );
    let pkt = agent
        .sign_response(&sign_payload_for(&key, b"no-host"))
        .await
        .unwrap();
    assert_eq!(pkt[4], 14u8);
    // Without any host hint the prompt is the generic form.
    let prompts = allow.prompts.lock().unwrap();
    assert_eq!(prompts[0], "Allow SSH signature? [y/N] ");
}

/// V1-SESSION-012: after any host locks the vault, the agent's next signing
/// request is refused (A2) even though the keys already sit in this process's
/// memory — the shared row is re-read per sign through the connection captured
/// at key load, never cached. The agent's own unlock at key load arms the row
/// tagged `agent` (ruling 3 write path), and once a host holding the master
/// password unlocks again, signing works without reloading the keys.
#[tokio::test]
async fn sign_refused_after_another_host_locks_and_released_on_unlock() {
    let _guard = env_lock();
    clear_test_key_env();
    for var in [
        "PERSONA_AGENT_TARGET_HOST",
        "PERSONA_AGENT_TARGET_HOST_HINT",
        "PERSONA_AGENT_SSH_DEST",
        "SSH_CONNECTION",
        "SSH_CLIENT",
    ] {
        std::env::remove_var(var);
    }
    std::env::set_var("PERSONA_MASTER_PASSWORD", "master-pin");

    // Seed a vault holding one SSH credential.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("identities.db");
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();
    let mut service = persona_core::PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    let identity = service
        .create_identity(
            "agent-lock-test".to_string(),
            persona_core::models::IdentityType::Personal,
        )
        .await
        .unwrap();
    let seed = [31u8; 32];
    let (pub_line, pub_blob) = openssh_pub_line(seed);
    let _cred = service
        .create_credential(
            identity.id,
            "locked-signing".to_string(),
            persona_core::models::CredentialType::SshKey,
            persona_core::models::SecurityLevel::High,
            &ssh_credential_data(seed, &pub_line),
        )
        .await
        .unwrap();
    drop(service);

    // Load through the production path: the agent authenticates (arming the
    // shared row tagged `agent`) and holds the key in memory.
    let mut agent = Agent::default();
    agent.load_keys_from_persona(&db_path).await.unwrap();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    assert_eq!(agent.keys.len(), 1);
    assert_eq!(agent.keys[0].public_blob, pub_blob);

    let payload = {
        let mut p = Vec::new();
        write_ssh_string(&mut p, &agent.keys[0].public_blob).unwrap();
        write_ssh_string(&mut p, b"locked-vault-data").unwrap();
        p.extend_from_slice(&0u32.to_be_bytes());
        p
    };

    // Active row: the sign answers with a signature.
    let pkt = agent.sign_response(&payload).await.unwrap();
    assert_eq!(pkt[4], 14u8, "signing works while the row is active");

    // Another host locks the vault.
    {
        let db = persona_core::Database::from_file(&db_path).await.unwrap();
        let mut desktop = persona_core::PersonaService::new(db).await.unwrap();
        desktop.set_session_armer("desktop");
        assert_eq!(
            desktop.authenticate_user("master-pin").await.unwrap(),
            persona_core::auth::authentication::AuthResult::Success
        );
        desktop.lock().await;
        drop(desktop);
    }

    // A2: the next sign is refused — an SSH_AGENT_FAILURE packet, no
    // signature, and the in-memory key is not consumed for one.
    let pkt = agent.sign_response(&payload).await.unwrap();
    assert_eq!(pkt[4], 5u8, "a lock set by any host refuses the next sign");

    // Recovery: a host holding the master password unlocks; signs work again
    // with the same in-memory keys (no reload needed).
    {
        let db = persona_core::Database::from_file(&db_path).await.unwrap();
        let mut desktop = persona_core::PersonaService::new(db).await.unwrap();
        desktop.set_session_armer("desktop");
        assert_eq!(
            desktop.authenticate_user("master-pin").await.unwrap(),
            persona_core::auth::authentication::AuthResult::Success
        );
        drop(desktop);
    }
    let pkt = agent.sign_response(&payload).await.unwrap();
    assert_eq!(pkt[4], 14u8, "signing resumes after another host unlocks");
}
