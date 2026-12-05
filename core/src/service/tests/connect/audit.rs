use super::*;

/// Boundedness of the unknown:{fingerprint} throttle table (audit batch 2 #7): every randomly
/// forged token has a distinct fingerprint, so without a cap requests replaying random tokens
/// could blow memory up without bound. Past the cap, new keys are dropped (false = no audit
/// written) and the table length stays capped; the throttling semantics of keys already in the
/// window are unaffected by the flood.
#[tokio::test]
async fn connect_throttle_marks_table_is_bounded() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let service = PersonaService::new(db).await.unwrap();
    let max = PersonaService::CONNECT_THROTTLE_MARKS_MAX;

    for i in 0..max {
        assert!(
            service.connect_throttle_should_write(&format!("unknown:fill-{i}")),
            "cap 内的 key 都应放行写入"
        );
    }
    assert_eq!(
        service.connect_audit_marks.lock().unwrap().len(),
        max,
        "表长恰好到上限"
    );

    // During the flood new keys are dropped and the table length stops growing.
    assert!(!service.connect_throttle_should_write("unknown:overflow"));
    assert!(!service.connect_throttle_should_write(&format!("unknown:fill-{max}")));
    assert_eq!(service.connect_audit_marks.lock().unwrap().len(), max);

    // A key already in the window keeps being throttled (false, no rewrite, no growth).
    assert!(!service.connect_throttle_should_write("unknown:fill-0"));
}

/// Expiry bound to the principal (migration 019): a token not yet expired authenticates; an
/// expired one gets the same-shaped denial (same shape as revocation) plus a failure audit.
/// At creation time, past timestamps are rejected.
#[tokio::test]
async fn connect_authenticate_rejects_expired_token() {
    let (service, db) = connect_fixture().await;

    let (presented, row) = service
        .create_connect_token(
            "valid".into(),
            connect_read_scope(),
            Some("browser-extension".into()),
            Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        )
        .await
        .unwrap();
    assert_eq!(row.principal.as_deref(), Some("browser-extension"));
    assert!(service
        .connect_authenticate(&presented)
        .await
        .unwrap()
        .is_some());

    // At creation: past/present timestamps are rejected outright.
    let past = service
        .create_connect_token(
            "past".into(),
            connect_read_scope(),
            None,
            Some(chrono::Utc::now() - chrono::Duration::seconds(1)),
        )
        .await
        .unwrap_err();
    assert!(past.to_string().contains("expiry must be in the future"));

    // Expiry mid-flight: write a past timestamp straight to the database; authenticate denies and records a throttled audit.
    let (stale, stale_row) = service
        .create_connect_token(
            "stale".into(),
            connect_read_scope(),
            None,
            Some(chrono::Utc::now() + chrono::Duration::seconds(60)),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE connect_tokens SET expires_at = ? WHERE id = ?")
        .bind((chrono::Utc::now() - chrono::Duration::seconds(1)).to_rfc3339())
        .bind(stale_row.id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    assert!(service
        .connect_authenticate(&stale)
        .await
        .unwrap()
        .is_none());

    let audit_repo = AuditLogRepository::new(db);
    let used = audit_repo
        .find_by_action(&AuditAction::ConnectTokenUsed)
        .await
        .unwrap();
    assert!(
        used.iter().any(|a| !a.success
            && a.error_message
                .as_deref()
                .is_some_and(|m| m.contains("expired"))),
        "expiry denial must be audited: {used:?}"
    );
}

/// Out-of-scope denials write an audit (architecture correction batch 2): previously scope denials
/// produced zero audits. An out-of-scope single-item read returns None (anti-probing) while also
/// recording an UnauthorizedAccess entry.
#[tokio::test]
async fn connect_scope_denial_writes_unauthorized_access_audit() {
    let (service, db) = connect_fixture().await;
    let id_a = service
        .create_identity("A".into(), IdentityType::Personal)
        .await
        .unwrap();
    let id_b = service
        .create_identity("B".into(), IdentityType::Personal)
        .await
        .unwrap();
    let cred_b = service
        .create_credential(
            id_b.id,
            "B login".into(),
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

    let mut scope = connect_read_scope();
    scope.identities = vec![id_a.id];
    let token = token_of(&scope);

    // An out-of-scope single-item read: None plus exactly one UnauthorizedAccess.
    assert!(service
        .connect_get_item_data(&token, &cred_b.id)
        .await
        .unwrap()
        .is_none());
    let audit_repo = AuditLogRepository::new(db);
    let denials = audit_repo
        .find_by_action(&AuditAction::UnauthorizedAccess)
        .await
        .unwrap();
    assert_eq!(denials.len(), 1, "exactly one scope denial audited");
    assert!(!denials[0].success);
    assert!(
        denials[0]
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("outside scope")),
        "denial audit must name the reject point: {:?}",
        denials[0].error_message
    );

    // In-scope reads write no denial audit.
    assert!(service
        .connect_get_item_data(&token_of(&connect_read_scope()), &cred_b.id)
        .await
        .unwrap()
        .is_some());
    let after = audit_repo
        .find_by_action(&AuditAction::UnauthorizedAccess)
        .await
        .unwrap();
    assert_eq!(after.len(), 1, "granted read must not add a denial audit");
}
