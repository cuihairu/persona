use super::*;

#[tokio::test]
async fn connect_token_requires_unlocked_vault() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let service = PersonaService::new(db).await.unwrap();
    assert!(!service.is_unlocked());

    // A locked vault rejects the admin surface: the sensitive gate fires before the unlock gate and
    // reports an authentication failure per the SERVICE_LOCKED semantics (the desktop returns to the
    // unlock screen on this); the data plane's VaultLocked/503 semantics are covered by
    // connect_hides_archived_items_and_gates_when_locked.
    let err = service
        .create_connect_token("t".into(), connect_read_scope(), None, None)
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PersonaError>(),
        Some(PersonaError::AuthenticationFailed(_))
    ));
    assert_vault_locked_but_auth_gate_first_free(service.list_connect_tokens().await.unwrap_err());
}

#[tokio::test]
async fn connect_token_lifecycle_hash_only_storage_and_revocation() {
    let (service, db) = connect_fixture().await;

    let (presented, row) = service
        .create_connect_token("  ci runner  ".into(), connect_read_scope(), None, None)
        .await
        .unwrap();
    // Plaintext shape: prefix + 32B base64url (43 chars); the hash/fingerprint match the presented value
    assert!(presented.starts_with("pconn_"));
    assert_eq!(presented.len(), "pconn_".len() + 43);
    assert_eq!(row.label, "ci runner");
    assert_eq!(row.hash, crate::connect::hash_token(&presented).unwrap());
    assert_eq!(
        row.fingerprint,
        crate::connect::fingerprint_from_hash(&row.hash)
    );
    assert!(row.last_used_at.is_none() && row.revoked_at.is_none());

    // The database holds only the hash (64 hex) and the fingerprint; the presented plaintext is never stored
    let raw = sqlx::query("SELECT hash, fingerprint FROM connect_tokens")
        .fetch_all(db.pool())
        .await
        .unwrap();
    assert_eq!(raw.len(), 1);
    let stored_hash: String = raw[0].get("hash");
    assert_eq!(stored_hash, row.hash);
    assert_eq!(stored_hash.len(), 64);
    assert!(!stored_hash.contains("pconn_"));

    // Auth hit + last_used persisted
    assert!(service
        .connect_authenticate(&presented)
        .await
        .unwrap()
        .is_some());
    let listed = service.list_connect_tokens().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].last_used_at.is_some());

    // Revocation takes effect immediately; a repeat revocation is idempotent and returns false
    assert!(service.revoke_connect_token(&row.id).await.unwrap());
    assert!(!service.revoke_connect_token(&row.id).await.unwrap());
    assert!(service
        .connect_authenticate(&presented)
        .await
        .unwrap()
        .is_none());

    // Unknown/malformed tokens are always None (same shape, anti-probing)
    assert!(service
        .connect_authenticate("pconn_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .await
        .unwrap()
        .is_none());
    assert!(service
        .connect_authenticate("garbage-without-prefix")
        .await
        .unwrap()
        .is_none());
}

/// The token-management ruling (`V1-AUTHZ-012`): issuing and revoking are
/// vault-level management writes judged through the unified gate — the local
/// face keeps issuing and revoking (its sensitive gate still fires behind the
/// ruling), while a connect token or an agent key is refused outright and the
/// token table stays untouched.
#[tokio::test]
async fn token_management_rulings_keep_issuance_local_only() {
    let (_db, service) = unlocked_service().await;

    // The local face: create still works end to end.
    let (presented, row) = service
        .create_connect_token("admin".into(), connect_read_scope(), None, None)
        .await
        .unwrap();
    assert!(!presented.is_empty());

    // A connect token can never issue a token — not even a wide scope —
    // and the table gains no row.
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        },
    };
    let err = service
        .create_connect_token_as(
            &token,
            AuthzContext::CONNECT,
            "laundered".into(),
            connect_read_scope(),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    assert_eq!(service.list_connect_tokens().await.unwrap().len(), 1);

    // Nor can it revoke: the row stays active, proven by the local revoke
    // succeeding afterwards.
    let err = service
        .revoke_connect_token_as(&token, AuthzContext::CONNECT, &row.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    assert!(service.revoke_connect_token(&row.id).await.unwrap());

    // An agent key has no management face either (sign-only principal).
    let agent = AuthzPrincipal::AgentKey {
        credential_id: Uuid::new_v4(),
        identity_id: Uuid::new_v4(),
    };
    let err = service
        .revoke_connect_token_as(&agent, AuthzContext::AGENT, &row.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("only support signing")),
        "{err}"
    );

    // The local face already saw the revocation; idempotence is unchanged.
    assert!(!service.revoke_connect_token(&row.id).await.unwrap());
}
