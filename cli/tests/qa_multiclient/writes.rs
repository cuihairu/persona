use super::*;

// ------------------------------------------------------------------ V1-QA-009

/// Same-vault concurrent writes (todo V1-QA-009): two independent clients
/// (separate connections, both unlocked) add credentials at the same moment
/// and edit the same record at the same moment. Every outcome must be the
/// predicted one — SQLite serializes the writers, so both adds land and the
/// concurrent edit converges to a single last-writer state — and the read
/// back plus the audit trail must agree with what the clients did.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa009_same_vault_concurrent_writes_converge_with_consistent_audit() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa009").await;
    let identity = identity_a_id(&rig);

    // Two independent unlocked clients on the same vault.
    let client1 = desktop_host(&rig).await;
    let client2 = desktop_host(&rig).await;

    let make_data = |name: &str| {
        CredentialData::Password(persona_core::models::PasswordCredentialData {
            password: format!("pw-{name}"),
            email: Some("alice@example.com".to_string()),
            security_questions: vec![],
        })
    };
    let id1 = identity;
    let id2 = identity;
    let data_one = make_data("one");
    let data_two = make_data("two");
    let (r1, r2) = tokio::join!(
        client1.create_credential(
            id1,
            "Concurrent One".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &data_one,
        ),
        client2.create_credential(
            id2,
            "Concurrent Two".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &data_two,
        ),
    );
    let cred1 = r1.unwrap_or_else(|e| {
        panic!(
            "client1 concurrent add on {} failed: {e}",
            rig.db_path.display()
        )
    });
    let cred2 = r2.unwrap_or_else(|e| {
        panic!(
            "client2 concurrent add on {} failed: {e}",
            rig.db_path.display()
        )
    });
    assert_ne!(
        cred1.id,
        cred2.id,
        "concurrent adds must create distinct records on {}",
        rig.db_path.display()
    );

    // Read back from a third connection: both records exist exactly once.
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        use persona_core::storage::CredentialRepository;
        use persona_core::Repository as _;
        let repo = CredentialRepository::new(db);
        let back1 = repo
            .find_by_id(&cred1.id)
            .await
            .expect("read back cred1")
            .unwrap_or_else(|| panic!("cred1 {} missing on {}", cred1.id, rig.db_path.display()));
        let back2 = repo
            .find_by_id(&cred2.id)
            .await
            .expect("read back cred2")
            .unwrap_or_else(|| panic!("cred2 {} missing on {}", cred2.id, rig.db_path.display()));
        assert_eq!(back1.name, "Concurrent One");
        assert_eq!(back2.name, "Concurrent Two");
    }

    // Concurrent edit of the SAME record: both writers submit a different
    // url; the record must converge to exactly one of them (last writer
    // wins), never a torn mixture.
    let mut edit1 = cred1.clone();
    edit1.url = Some("https://one.example.com/login".to_string());
    let mut edit2 = cred1.clone();
    edit2.url = Some("https://two.example.com/login".to_string());
    let idc = cred1.id;
    let (e1, e2) = tokio::join!(
        client1.update_credential(&edit1),
        client2.update_credential(&edit2),
    );
    let out1 = e1.map(|_| ());
    let out2 = e2.map(|_| ());
    // Every outcome must be success (serialized) — a busy/conflict error
    // would also be a *predictable* outcome, but SQLite's write lock makes
    // pure success the expected shape here.
    match (&out1, &out2) {
        (Ok(()), Ok(())) => {}
        (other1, other2) => panic!(
            "concurrent edit on {} produced an unpredictable outcome: client1={other1:?} client2={other2:?}",
            rig.db_path.display()
        ),
    }
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        use persona_core::storage::CredentialRepository;
        use persona_core::Repository as _;
        let repo = CredentialRepository::new(db);
        let back = repo
            .find_by_id(&idc)
            .await
            .expect("read back the edited record")
            .unwrap_or_else(|| {
                panic!("edited record {} missing on {}", idc, rig.db_path.display())
            });
        assert!(
            back.url == Some("https://one.example.com/login".to_string())
                || back.url == Some("https://two.example.com/login".to_string()),
            "the edited record on {} must converge to exactly one writer's url (got {:?})",
            rig.db_path.display(),
            back.url
        );
    }

    // The audit trail must show both adds as successful events with the
    // right credential ids.
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT action, credential_id FROM audit_logs
             WHERE action IN ('credential_created', 'credential_updated')
               AND credential_id IN (?, ?)
             ORDER BY action",
        )
        .bind(cred1.id.to_string())
        .bind(cred2.id.to_string())
        .fetch_all(db.pool())
        .await
        .expect("read the audit trail");
        let created = rows
            .iter()
            .filter(|(action, _)| action == "credential_created")
            .count();
        assert_eq!(
            created,
            2,
            "both concurrent adds must be audited on {} (got {created:?} created rows: {rows:?})",
            rig.db_path.display()
        );
        let updated = rows
            .iter()
            .filter(|(action, _)| action == "credential_updated")
            .count();
        assert!(
            updated >= 1,
            "the concurrent edits must leave at least one audit event on {} (rows: {rows:?})",
            rig.db_path.display()
        );
    }
}
