use super::*;

// ----- Shared cross-process session row (session contract ruling 3, V1-SESSION-003) -----

/// A fresh (or legacy) vault migrates to the shared session row: exactly one
/// row, locked defaults, nothing armed.
#[tokio::test]
async fn vault_sessions_row_exists_with_locked_defaults_after_migration() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let service = PersonaService::new(db.clone()).await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.unlock_epoch, 0);
    assert!(row.locked);
    assert_eq!(row.armed_at, None);
    assert_eq!(row.absolute_timeout_secs, 3600);
    assert_eq!(row.identity_id, None);
    assert_eq!(row.armed_by, None);
}

/// V1-SESSION-010 read side (the predicate every gated entry point shares): a
/// row locked by another client refuses, the armed absolute deadline refuses,
/// and the locker's own unlock re-arms the row and releases the gate again —
/// observed across two connections, with the reader never caching the row.
#[tokio::test]
async fn shared_session_gate_refuses_lock_and_deadline_and_releases_on_advance() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("gate.vault"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let mut writer = PersonaService::new(db.clone()).await.unwrap();
    let reader = PersonaService::new(
        Database::from_file(dir.path().join("gate.vault"))
            .await
            .unwrap(),
    )
    .await
    .unwrap();

    // The migration seed is the pre-session state, not a lock: nothing has ever
    // been armed, so the gate lets the first unlock through.
    reader.ensure_shared_session_unlocked().await.unwrap();

    // Unlock arms the row (ruling 3 write path, tagged by the declaring host).
    writer.set_session_armer("desktop");
    writer.initialize_user("master-pin").await.unwrap();
    assert!(matches!(
        writer.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    let row = reader.observe_session_state().await.unwrap();
    assert!(!row.locked);
    assert_eq!(row.armed_by.as_deref(), Some("desktop"));
    reader.ensure_shared_session_unlocked().await.unwrap();

    // A lock by that client refuses every reader: the error carries the
    // contract's `vault_locked` marker and names the locking client.
    writer.lock().await;
    let err = reader.ensure_shared_session_unlocked().await.unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<crate::PersonaError>(),
            Some(crate::PersonaError::VaultLocked(msg)) if msg.contains("armed by `desktop`")
        ),
        "{err}"
    );

    // The locker's own unlock re-arms the row and releases the gate again.
    writer.set_session_armer("desktop");
    assert!(matches!(
        writer.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    reader.ensure_shared_session_unlocked().await.unwrap();

    // The absolute deadline is judged locally, with no lock involved: a
    // back-dated arm refuses on this process's own clock.
    sqlx::query(
        "UPDATE vault_sessions SET armed_at = '2020-01-01T00:00:00+00:00', absolute_timeout_secs = 60 WHERE id = 1",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let err = reader.ensure_shared_session_unlocked().await.unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<crate::PersonaError>(),
            Some(crate::PersonaError::VaultLocked(msg)) if msg.contains("absolute deadline")
        ),
        "{err}"
    );
}

/// The honest "old vault migrates" case: apply migrations 1..=22 (the
/// previous schema era) to a file vault, then open it with this build's
/// embedded chain — 023 must apply cleanly and yield the locked defaults.
#[tokio::test]
async fn vault_at_previous_schema_era_applies_session_migration() {
    use std::borrow::Cow;
    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("old-era.vault"))
        .await
        .unwrap();
    let full = sqlx::migrate!("./migrations");
    let older: Vec<sqlx::migrate::Migration> =
        full.iter().filter(|m| m.version <= 22).cloned().collect();
    let old_era = sqlx::migrate::Migrator {
        migrations: Cow::Owned(older),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    old_era.run(db.pool()).await.unwrap();
    // Pre-023 the table does not exist yet.
    assert!(sqlx::query("SELECT unlock_epoch FROM vault_sessions")
        .fetch_all(db.pool())
        .await
        .is_err());
    // This build opens the vault: the additive migration lands.
    db.migrate().await.unwrap();
    let service = PersonaService::new(db.clone()).await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.unlock_epoch, 0);
    assert!(row.locked);
}

/// Two independent connections observe lock/unlock progression through the
/// shared row, and re-locking an already-locked row does not bump the epoch.
#[tokio::test]
async fn two_connections_observe_lock_and_unlock_progression() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("shared.vault"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let service = PersonaService::new(db).await.unwrap();
    // A truly independent second connection (its own pool to the same file)
    // playing the other process.
    let watcher_db = Database::from_file(dir.path().join("shared.vault"))
        .await
        .unwrap();
    let watcher = PersonaService::new(watcher_db).await.unwrap();

    // Unlock: epoch 1, armed, visible to the other connection immediately.
    service.advance_unlocked_session("desktop").await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert!(!row.locked);
    assert_eq!(row.unlock_epoch, 1);
    assert_eq!(row.armed_by.as_deref(), Some("desktop"));
    assert!(row.armed_at.is_some());

    // Lock: epoch 2, visible to the other connection.
    service.mark_session_locked().await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert!(row.locked);
    assert_eq!(row.unlock_epoch, 2);

    // Re-lock is an idempotent no-op: no epoch bump, state stays locked.
    service.mark_session_locked().await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert!(row.locked);
    assert_eq!(row.unlock_epoch, 2);

    // Unlock again advances from the epoch the watcher saw.
    service.advance_unlocked_session("cli").await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert!(!row.locked);
    assert_eq!(row.unlock_epoch, 3);
    assert_eq!(row.armed_by.as_deref(), Some("cli"));
}

/// The absolute cap is copied from the configured timeout at arm time; the
/// "never" tier (0) never expires (i64::MAX).
#[tokio::test]
async fn armed_absolute_cap_copies_configured_timeout() {
    let (_db, mut service) = unlocked_service().await;
    service.set_auto_lock_timeout(std::time::Duration::from_secs(600));
    service.advance_unlocked_session("desktop").await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.absolute_timeout_secs, 600);

    service.set_auto_lock_timeout(std::time::Duration::from_secs(0));
    service.advance_unlocked_session("desktop").await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.absolute_timeout_secs, i64::MAX);
}

/// The row is session metadata only: exactly the contract's eight columns.
#[tokio::test]
async fn session_row_holds_only_contracted_metadata() {
    use sqlx::Row;
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let rows = db
        .fetch_all("PRAGMA table_info(vault_sessions)")
        .await
        .unwrap();
    let names: Vec<String> = rows.iter().map(|r| r.get::<String, _>("name")).collect();
    assert_eq!(
        names,
        vec![
            "id",
            "unlock_epoch",
            "locked",
            "armed_at",
            "absolute_timeout_secs",
            "identity_id",
            "armed_by",
            "updated_at",
        ]
    );
}
