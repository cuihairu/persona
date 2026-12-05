use super::*;

/// `V1-AUDIT-004`: a token's grant, use, refusals and revocation all resolve
/// to one stable, non-secret subject. Every lifecycle row carries the same
/// `token_subject` trace key (`connect_token:<fingerprint>`) and, on
/// management edges, the caller is recorded as the acting subject; no audit
/// row ever contains the token plaintext or its stored hash.
#[tokio::test]
async fn token_lifecycle_audit_traces_grant_use_refusal_and_revocation_to_one_subject() {
    let (service, db) = connect_fixture().await;

    let (presented, row) = service
        .create_connect_token(
            "audit004 device".into(),
            connect_read_scope(),
            Some("audit004-subject".into()),
            None,
        )
        .await
        .unwrap();

    // One successful use, then a revocation and the refusal that follows.
    assert!(service
        .connect_authenticate(&presented)
        .await
        .unwrap()
        .is_some());
    assert!(service.revoke_connect_token(&row.id).await.unwrap());
    assert!(service
        .connect_authenticate(&presented)
        .await
        .unwrap()
        .is_none());
    // An unknown token: no row exists, but the presented value still derives
    // the same subject shape.
    assert!(service
        .connect_authenticate("pconn_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .await
        .unwrap()
        .is_none());

    // Idempotent re-revocation writes no second row.
    assert!(!service.revoke_connect_token(&row.id).await.unwrap());

    let audit_repo = AuditLogRepository::new(db);
    let created = audit_repo
        .find_by_action(&AuditAction::ConnectTokenCreated)
        .await
        .unwrap();
    let used = audit_repo
        .find_by_action(&AuditAction::ConnectTokenUsed)
        .await
        .unwrap();
    let revoked = audit_repo
        .find_by_action(&AuditAction::ConnectTokenRevoked)
        .await
        .unwrap();
    assert_eq!(created.len(), 1, "exactly one grant row");
    assert_eq!(revoked.len(), 1, "exactly one revocation row");
    // One success (the use), one refusal after revocation, one unknown-token refusal.
    let used_success = used.iter().find(|l| l.success).expect("use row");
    let used_refusals: Vec<_> = used.iter().filter(|l| !l.success).collect();
    assert_eq!(used_refusals.len(), 2, "two refusal rows");
    assert!(used_refusals.iter().any(|l| l
        .error_message
        .as_deref()
        .is_some_and(|m| m.contains("revoked"))));
    assert!(used_refusals.iter().any(|l| l
        .error_message
        .as_deref()
        .is_some_and(|m| m.contains("unknown"))));

    // The grant names the calling principal as actor and the token's stable
    // subject identifiers as the row's subject.
    let grant = &created[0];
    let subject = row.subject_label();
    assert_eq!(grant.principal.as_deref(), Some("local_session"));
    assert_eq!(
        grant.resource_id.as_deref(),
        Some(row.id.to_string().as_str())
    );
    assert_eq!(
        grant.metadata.get("token_subject").map(String::as_str),
        Some(subject.as_str()),
        "grant row must carry the stable token_subject trace key"
    );
    assert_eq!(
        grant.metadata.get("bound_principal").map(String::as_str),
        Some("audit004-subject"),
        "grant row must record the subject the token was bound to"
    );
    assert!(grant.error_message.is_none());

    // The revocation names the same subject trace key with the same row id,
    // attributed to the calling principal.
    let revocation = &revoked[0];
    assert_eq!(revocation.principal.as_deref(), Some("local_session"));
    assert_eq!(
        revocation.resource_id.as_deref(),
        Some(row.id.to_string().as_str())
    );
    assert_eq!(
        revocation.metadata.get("token_subject").map(String::as_str),
        Some(subject.as_str()),
        "revocation row must share the grant row's token_subject key"
    );
    assert_eq!(
        revocation
            .metadata
            .get("bound_principal")
            .map(String::as_str),
        Some("audit004-subject")
    );

    // The successful use names the token itself as the acting subject on its
    // own data plane, sharing the trace key and the row id.
    assert_eq!(
        used_success.principal.as_deref(),
        Some(subject.as_str()),
        "use row must name the token as the acting subject"
    );
    assert_eq!(
        used_success.resource_id.as_deref(),
        Some(row.id.to_string().as_str())
    );
    assert_eq!(
        used_success
            .metadata
            .get("token_subject")
            .map(String::as_str),
        Some(subject.as_str()),
        "use row must share the revocation row's token_subject key"
    );
    assert_eq!(
        used_success
            .metadata
            .get("bound_principal")
            .map(String::as_str),
        Some("audit004-subject")
    );

    // Refusal rows carry the same subject shape (the revoked-token one has a
    // row to name; the unknown one derives its fingerprint from the
    // presented value alone).
    let revoked_refusal = used_refusals
        .iter()
        .find(|l| {
            l.error_message
                .as_deref()
                .is_some_and(|m| m.contains("revoked"))
        })
        .expect("revoked-token refusal row");
    assert_eq!(
        revoked_refusal.principal.as_deref(),
        Some(subject.as_str()),
        "token-plane refusal must still name the token subject"
    );
    assert_eq!(
        revoked_refusal
            .metadata
            .get("token_subject")
            .map(String::as_str),
        Some(subject.as_str())
    );
    assert_eq!(
        revoked_refusal.resource_id.as_deref(),
        Some(row.id.to_string().as_str())
    );
    let unknown_refusal = used_refusals
        .iter()
        .find(|l| {
            l.error_message
                .as_deref()
                .is_some_and(|m| m.contains("unknown"))
        })
        .expect("unknown-token refusal row");
    let unknown_fp = crate::connect::fingerprint_from_hash(
        &crate::connect::hash_token("pconn_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
    );
    assert_eq!(
        unknown_refusal.principal.as_deref(),
        Some(format!("connect_token:{unknown_fp}").as_str()),
        "unknown-token refusal must carry the same subject shape"
    );
    assert_eq!(
        unknown_refusal
            .metadata
            .get("token_subject")
            .map(String::as_str),
        Some(format!("connect_token:{unknown_fp}").as_str())
    );
    assert!(unknown_refusal.resource_id.is_none(), "no row to name");

    // No token material anywhere in the lifecycle rows: neither the plaintext
    // nor the stored hash, and only the 16-hex fingerprint ever appears.
    for row_audit in created.iter().chain(used.iter()).chain(revoked.iter()) {
        let json = serde_json::to_string(row_audit).unwrap();
        assert!(
            !json.contains(&presented) && !json.contains(&row.hash),
            "audit row must never carry token material: {json}"
        );
        assert!(
            !json.contains("pconn_"),
            "audit row must not carry the token prefix: {json}"
        );
        assert!(
            !json.contains("pconn_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "audit row must not carry a presented unknown token: {json}"
        );
    }
}

mod audit;
mod lifecycle;
mod scope;
