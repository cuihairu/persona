use super::*;

// ------------------------------------------------------------------ V1-QA-007

/// The interruption window between the business write's commit and the sync
/// capture enqueue (todo V1-QA-007). The primary write and the oplog entry
/// are separate transactions by design ("a seal failure only skips the
/// capture and never affects the primary write"), so a crash between them
/// leaves a row the next sync never learns about: the push queue is fed
/// only from `sync_oplog`, with no reconciliation scan against the item
/// tables. This rig pins that current semantics deterministically — the
/// lost-sync-coverage outcome is recorded and the recovery mechanism is
/// registered as its own task (see the todo ledger).
#[derive(Default)]
struct RecordingCapture {
    seen: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl persona_core::sync::capture::SyncCapture for RecordingCapture {
    async fn capture(
        &self,
        item_id: uuid::Uuid,
        _kind: persona_core::sync::oplog::ItemKind,
        _op: persona_core::sync::oplog::OpType,
        _ciphertext: Option<Vec<u8>>,
        _item_key: Option<zeroize::Zeroizing<[u8; 32]>>,
        _deleted_at: Option<chrono::DateTime<chrono::Utc>>,
    ) {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(item_id.to_string());
    }
}

#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa007_write_without_sync_capture_stays_missing_from_the_next_sync() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa007").await;
    let identity = identity_a_id(&rig);

    // Client A writes with no capture attached — the exact row/oplog state a
    // crash between the primary commit and the enqueue leaves behind.
    let client_a = desktop_host(&rig).await;
    let crashed = client_a
        .create_credential(
            identity,
            "Crash Window Item".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(persona_core::models::PasswordCredentialData {
                password: "pw-crash".to_string(),
                email: Some("alice@example.com".to_string()),
                security_questions: vec![],
            }),
        )
        .await
        .expect("client A must write the business row");

    // The row exists, but the oplog never learned about it.
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        let (ops,) =
            sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM sync_oplog WHERE item_id = ?")
                .bind(crashed.id.to_string())
                .fetch_one(db.pool())
                .await
                .expect("count oplog rows for the crash item");
        assert_eq!(
            ops,
            0,
            "the interrupted write must have no sync op on {}",
            rig.db_path.display()
        );
    }

    // The "restart": a fresh client attaches a recording capture (the next
    // sync session) and writes again. The capture sees only the NEW item —
    // the crash-window item is not enqueued retroactively, so the next
    // sync cannot converge it.
    let capture = std::sync::Arc::new(RecordingCapture::default());
    let client_b = desktop_host(&rig).await;
    client_b.attach_sync_capture(Some(capture.clone())).await;
    let fresh = client_b
        .create_credential(
            identity,
            "Post Restart Item".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(persona_core::models::PasswordCredentialData {
                password: "pw-fresh".to_string(),
                email: Some("alice@example.com".to_string()),
                security_questions: vec![],
            }),
        )
        .await
        .expect("client B must write after the restart");

    let seen = capture
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(
        seen,
        vec![fresh.id.to_string()],
        "the next sync session must see only post-restart writes on {} (crash item {} never enqueued)",
        rig.db_path.display(),
        crashed.id
    );

    // The business plane is intact: both rows read back fine — the loss is
    // sync-coverage only, which is what the recovery task must address.
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        use persona_core::storage::CredentialRepository;
        use persona_core::Repository as _;
        let repo = CredentialRepository::new(db);
        for (id, title) in [
            (crashed.id, "Crash Window Item"),
            (fresh.id, "Post Restart Item"),
        ] {
            let back = repo
                .find_by_id(&id)
                .await
                .expect("read back after the window")
                .unwrap_or_else(|| panic!("{title} {} missing on {}", id, rig.db_path.display()));
            assert_eq!(back.name, title);
        }
    }
}
