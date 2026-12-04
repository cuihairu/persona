use super::*;

#[tokio::test]
async fn test_query_audit_log_filter_branches() {
    let (_db, service) = unlocked_service().await;
    // The real user (already `current_user`): audit rows carry an FK to
    // user_auth, so only an existing user id can label the logs.
    let user_id = service.current_user.expect("initialize_user set the user");

    let identity = service
        .create_identity("Filter Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();

    // Curated rows so every branch has deterministic data: a failure, a
    // security-sensitive success, and a plain success.
    service
        .log_audit(
            AuditAction::CredentialCreated,
            ResourceType::Credential,
            false,
            None,
            Some(identity.id),
            Some("seed failure".to_string()),
        )
        .await;
    service
        .log_audit(
            AuditAction::CredentialDecrypted,
            ResourceType::Credential,
            true,
            None,
            Some(identity.id),
            None,
        )
        .await;

    // user_id filter: dedicated query + in-memory re-check.
    let mine = service
        .query_audit_logs(AuditLogQuery {
            user_id: Some(user_id.to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!mine.is_empty());
    let uid_str = user_id.to_string();
    assert!(mine
        .iter()
        .all(|l| l.user_id.as_deref() == Some(uid_str.as_str())));

    let foreign = service
        .query_audit_logs(AuditLogQuery {
            user_id: Some("no-such-user".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(foreign.is_empty());

    // failures_only: dedicated query + the success-negation re-check.
    let failures = service
        .query_audit_logs(AuditLogQuery {
            failures_only: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!failures.is_empty());
    assert!(failures.iter().all(|l| !l.success));

    // security_sensitive_only: only the sensitive-action rows survive.
    let sensitive = service
        .query_audit_logs(AuditLogQuery {
            security_sensitive_only: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!sensitive.is_empty());
    assert!(sensitive
        .iter()
        .all(|l| { SECURITY_SENSITIVE_AUDIT_ACTIONS.contains(&l.action.to_string().as_str()) }));

    // Combined filter: the user branch stays the primary query while the
    // failure condition is re-checked in memory.
    let my_failures = service
        .query_audit_logs(AuditLogQuery {
            user_id: Some(user_id.to_string()),
            failures_only: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!my_failures.is_empty());
    assert!(my_failures
        .iter()
        .all(|l| !l.success && l.user_id.as_deref() == Some(uid_str.as_str())));

    // time_range: a window covering "now" matches (the existing suite
    // only checks the empty future window).
    let now = chrono::Utc::now();
    let in_window = service
        .query_audit_logs(AuditLogQuery {
            time_range: Some((
                now - chrono::Duration::hours(1),
                now + chrono::Duration::hours(1),
            )),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!in_window.is_empty());
}

#[tokio::test]
async fn test_audit_query_statistics_and_cleanup() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();

    let mut service = PersonaService::new(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();

    let identity = service
        .create_identity("Audit Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();

    // Full query: initialization + identity creation each leave at least one entry, ordered by timestamp desc
    let all = service
        .query_audit_logs(AuditLogQuery::default())
        .await
        .unwrap();
    assert!(!all.is_empty());
    assert!(
        all.windows(2).all(|w| w[0].timestamp >= w[1].timestamp),
        "audit logs must be ordered by timestamp desc"
    );

    // Filter by identity
    let by_identity = service
        .query_audit_logs(AuditLogQuery {
            identity_id: Some(identity.id),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!by_identity.is_empty());
    assert!(by_identity
        .iter()
        .all(|l| l.identity_id == Some(identity.id)));
    assert!(by_identity
        .iter()
        .any(|l| l.action.to_string() == "identity_created"));

    // Action filter (find_by_action primary query + in-memory recheck)
    let created = service
        .query_audit_logs(AuditLogQuery {
            action: Some(AuditAction::IdentityCreated),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(created
        .iter()
        .all(|l| l.action.to_string() == "identity_created"));

    // Limit truncation
    let limited = service
        .query_audit_logs(AuditLogQuery {
            limit: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(limited.len(), 1);

    // Statistics
    let stats = service.audit_log_statistics().await.unwrap();
    assert!(stats.total_logs > 0);

    // Time window set in the future -> empty
    let now = chrono::Utc::now();
    let future = service
        .query_audit_logs(AuditLogQuery {
            time_range: Some((
                now + chrono::Duration::hours(1),
                now + chrono::Duration::hours(2),
            )),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(future.is_empty());

    // Cleanup with a 0-day retention -> everything deleted
    let deleted = service.cleanup_audit_logs(0).await.unwrap();
    assert!(deleted > 0);
    let after = service
        .query_audit_logs(AuditLogQuery::default())
        .await
        .unwrap();
    assert!(after.is_empty());
}

// ----- Shared-gate ruling audit (V1-AUDIT-002) -----

/// The acceptance shape: on the same resource, one success and one overreach
/// are both attributable to the initiating principal (class label + ruled
/// action + reason), and no secret material appears in the structured rows.
#[tokio::test]
async fn gate_ruling_audit_traces_success_and_overreach_to_the_principal() {
    let (service, db) = connect_fixture().await;
    let identity = service
        .create_identity("Audit Ruling".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = service
        .create_credential(
            identity.id,
            "audit-ruling-target".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "ruling-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // Overreach: copy is never grantable to a connect token, even fully in
    // scope — the shared gate refuses and records the ruling.
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .copy_credential_data_as(&token, AuthzContext::CONNECT, &credential.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );

    // Success: the local session takes the same copy path on the same
    // resource (Sensitive tier — present a fresh copy verification first,
    // the V1-SEC-003 window).
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    let data = service
        .copy_credential_data_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &credential.id,
        )
        .await
        .unwrap()
        .expect("credential exists");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "ruling-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    let audit_repo = AuditLogRepository::new(db);
    let denied = audit_repo
        .find_by_action(&AuditAction::AuthzDenied)
        .await
        .unwrap();
    assert_eq!(denied.len(), 1, "exactly one overreach ruling: {denied:?}");
    assert!(!denied[0].success);
    assert_eq!(denied[0].principal.as_deref(), Some("connect_token"));
    assert!(
        denied[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("not grantable")),
        "overreach carries the ruling reason: {:?}",
        denied[0].reason
    );
    assert_eq!(denied[0].identity_id, Some(identity.id));
    assert_eq!(
        denied[0].metadata.get("action").map(String::as_str),
        Some("copy")
    );

    let allowed = audit_repo
        .find_by_action(&AuditAction::AuthzAllowed)
        .await
        .unwrap();
    // The setup's Create ruling plus the Copy ruling: both attributable to
    // the local session.
    assert!(
        allowed.len() >= 2,
        "create+copy rulings recorded: {allowed:?}"
    );
    assert!(allowed.iter().all(|l| l.success));
    assert!(allowed
        .iter()
        .all(|l| l.principal.as_deref() == Some("local_session")));
    let copy_rows: Vec<_> = allowed
        .iter()
        .filter(|l| l.metadata.get("action").map(String::as_str) == Some("copy"))
        .collect();
    assert_eq!(copy_rows.len(), 1, "the copy ruling is recorded once");
    assert_eq!(copy_rows[0].identity_id, Some(identity.id));

    // No secret material anywhere in the structured rows.
    for row in denied.iter().chain(allowed.iter()) {
        let json = serde_json::to_string(row).unwrap();
        assert!(!json.contains("ruling-secret"), "secret leaked: {json}");
    }

    // The hot Read face stays off the allow rows: an in-scope token read
    // succeeds without adding a ruling row.
    let read = service
        .get_credential_data_as(&token, AuthzContext::CONNECT, &credential.id)
        .await
        .unwrap()
        .expect("in-scope read succeeds");
    assert!(matches!(read, CredentialData::Password(_)));
    let after = audit_repo
        .find_by_action(&AuditAction::AuthzAllowed)
        .await
        .unwrap();
    assert_eq!(
        after.len(),
        allowed.len(),
        "the Read face records no ruling row"
    );
}

/// A2 overreach: after another host locks, a token principal's next
/// protected request refuses — and the refusal lands as a ruling row
/// naming the lock.
#[tokio::test]
async fn gate_ruling_audit_names_the_locked_shared_session() {
    let (service, db) = connect_fixture().await;
    let identity = service
        .create_identity("Audit Locked".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = seed_credential(
        &service,
        identity.id,
        "locked-target",
        CredentialType::Password,
    )
    .await;

    // Another host locks: only the shared row flips (this process itself
    // stays unlocked, isolating the cross-process contract's refusal path).
    // The low-level `unlock` in the fixture does not arm the shared row
    // (only the converged unlock entries do), so arm it here first — an
    // armed row is what makes the later lock a real refusal instead of the
    // bootstrap state that deliberately lets the first unlock create the
    // session.
    service.arm_shared_session().await;
    service.mark_session_locked().await.unwrap();

    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .get_credential_data_as(&token, AuthzContext::CONNECT, &credential.id)
        .await
        .unwrap_err();
    assert_vault_locked(err);

    let audit_repo = AuditLogRepository::new(db);
    let denied = audit_repo
        .find_by_action(&AuditAction::AuthzDenied)
        .await
        .unwrap();
    assert_eq!(
        denied.len(),
        1,
        "the locked-session refusal is audited: {denied:?}"
    );
    assert_eq!(denied[0].principal.as_deref(), Some("connect_token"));
    assert!(
        denied[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("locked")),
        "the row names the lock: {:?}",
        denied[0].reason
    );
}

/// The tier re-auth window lifecycle (`V1-AUDIT-003`): the window gate's
/// demand, the verification grant and the retry each leave a row correlated
/// to the same action label, and no row carries secret material. The demand
/// is the gate's own event — it is not recorded as a gate denial.
#[tokio::test]
async fn reauth_audit_correlates_demand_grant_and_retry_to_the_original_action() {
    let (service, db) = connect_fixture().await;
    let identity = service
        .create_identity("Reauth Audit".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = service
        .create_credential(
            identity.id,
            "reauth-audit-target".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "reauth-audit-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();
    let audit_repo = AuditLogRepository::new(db);

    // The demand: no fresh verification yet, so the copy gate refuses and
    // records its own audit event against the ruled action.
    let err = service
        .copy_credential_data_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &credential.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::ReauthRequired(msg)) if msg.contains("re-authentication")
        ),
        "{err}"
    );

    // The demand is not a gate denial — the refusal class stays the gate's.
    assert!(audit_repo
        .find_by_action(&AuditAction::AuthzDenied)
        .await
        .unwrap()
        .is_empty());
    let requested = audit_repo
        .find_by_action(&AuditAction::AuthzReauthRequested)
        .await
        .unwrap();
    assert_eq!(requested.len(), 1, "{requested:?}");
    assert!(!requested[0].success);
    assert_eq!(requested[0].principal.as_deref(), Some("local_session"));
    assert_eq!(
        requested[0].metadata.get("action").map(String::as_str),
        Some("copy")
    );
    assert_eq!(requested[0].identity_id, Some(identity.id));
    assert!(requested[0]
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("re-authentication")));

    // The outcome edge: the verification grant every face records on.
    service
        .record_operation_verification(AuthzAction::Copy)
        .await;
    let granted = audit_repo
        .find_by_action(&AuditAction::AuthzReauthGranted)
        .await
        .unwrap();
    assert_eq!(granted.len(), 1, "{granted:?}");
    assert!(granted[0].success);
    assert_eq!(
        granted[0].metadata.get("action").map(String::as_str),
        Some("copy"),
        "the grant correlates to the same action label as the demand"
    );

    // The retry passes and succeeds; the demand row is still the only one.
    let data = service
        .copy_credential_data_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &credential.id,
        )
        .await
        .unwrap()
        .expect("credential exists");
    assert!(matches!(data, CredentialData::Password(_)));
    assert_eq!(
        audit_repo
            .find_by_action(&AuditAction::AuthzReauthRequested)
            .await
            .unwrap()
            .len(),
        1,
        "a satisfied demand does not re-fire"
    );

    // No secret material anywhere in the verification rows.
    for row in requested.iter().chain(granted.iter()) {
        let json = serde_json::to_string(row).unwrap();
        assert!(
            !json.contains("reauth-audit-secret"),
            "secret leaked: {json}"
        );
    }
}

/// The session-level sensitive re-auth (`V1-AUDIT-003`, `V1-SEC-004`): after
/// the window closes, the demand is recorded against the ruled action of the
/// request that hit the gate (here `read`), and the gate that was open wrote
/// no demand row.
#[tokio::test]
async fn reauth_audit_tracks_the_session_level_demand_to_the_ruled_action() {
    let (db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Session Demand".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(
        &service,
        identity.id,
        "Gated Reauth Audit",
        CredentialType::Password,
    )
    .await;

    service
        .configure_auto_lock(crate::auth::AutoLockConfig {
            inactivity_timeout_secs: 900,
            absolute_timeout_secs: 0,
            require_reauth_sensitive: true,
            sensitive_operation_timeout_secs: 1,
        })
        .await
        .unwrap();

    // The production login path records the login as a sensitive
    // verification, so a fresh session's first read needs no demand row.
    let auth = service.authenticate_user("master-pin").await.unwrap();
    assert!(matches!(auth, AuthResult::Success));
    assert!(service.get_credential_data(&cred.id).await.is_ok());
    let audit_repo = AuditLogRepository::new(db);
    assert!(audit_repo
        .find_by_action(&AuditAction::AuthzReauthRequested)
        .await
        .unwrap()
        .is_empty());

    // After the window, the same operation is stopped and the demand row
    // names the ruled action of the request.
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    let err = service.get_credential_data(&cred.id).await.unwrap_err();
    assert!(
        err.to_string().contains("Re-authentication required"),
        "{err}"
    );
    let requested = audit_repo
        .find_by_action(&AuditAction::AuthzReauthRequested)
        .await
        .unwrap();
    assert_eq!(requested.len(), 1, "{requested:?}");
    assert_eq!(
        requested[0].metadata.get("action").map(String::as_str),
        Some("read"),
        "the session-level demand correlates to the ruled action"
    );
    assert!(audit_repo
        .find_by_action(&AuditAction::AuthzDenied)
        .await
        .unwrap()
        .is_empty());
}
