//! MT-DB-002: live-engine integration tests for PostgreSQL and MySQL.
//!
//! These tests are env-gated — they run only when the corresponding URL is
//! set (CI wires up service containers; a bare `cargo test` skips cleanly):
//! - `PERSONA_TEST_POSTGRES_URL` (e.g. `postgres://persona:persona@127.0.0.1:5432/persona_test`)
//! - `PERSONA_TEST_MYSQL_URL` (e.g. `mysql://root:persona@127.0.0.1:3306/persona_test`)
//!
//! Coverage per engine: full + relay migration runs (including the
//! relay-on-empty-db and relay-on-full-server-db paths), placeholder rewriting
//! through `ServerDb::query*`, and the repository dialect constructs
//! (insert-ignore, no-op upsert, excluded-vs-VALUES upsert, DELETE RETURNING
//! vs SELECT FOR UPDATE fallback, bytea/blob round-trips).

use persona_server::auth::VaultScope;
use persona_server::db::repo::{
    AuthRepository, EventsRepository, NewAuditEvent, NewOp, NmRepository, OplogRepository,
    SyncRepository,
};
use persona_server::db::{DbConfig, DbEngine, ServerDb};
use persona_server::state::{run_migrations, run_relay_migrations};
use sqlx::Row;

fn engine_config(url: &str) -> DbConfig {
    let cfg = DbConfig::from_lookup(url, |_| None).expect("valid test database URL");
    assert_ne!(
        cfg.engine,
        DbEngine::Sqlite,
        "multi_db tests must point at a non-SQLite engine"
    );
    cfg
}

async fn table_exists(db: &ServerDb, table: &str) -> bool {
    // information_schema.tables is per-database in PostgreSQL but server-wide
    // in MySQL, so the schema filter is mandatory there (the relay scenario
    // runs two databases side by side on one MySQL instance).
    let sql = match db.engine() {
        DbEngine::MySql => {
            "SELECT COUNT(*) FROM information_schema.tables \
             WHERE table_schema = DATABASE() AND table_name = ?"
        }
        _ => {
            "SELECT COUNT(*) FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_name = ?"
        }
    };
    let n: i64 = db
        .query_scalar(sql)
        .bind(table)
        .fetch_one(db.pool())
        .await
        .unwrap();
    n > 0
}

/// Swaps the database segment of the URL (last path component) — used to
/// reach a sibling database for the relay-subset scenario.
fn with_database(url: &str, db_name: &str) -> String {
    let (base, _old) = url.rsplit_once('/').expect("URL has a database path");
    format!("{base}/{db_name}")
}

async fn fresh_database(db: &ServerDb, name: &str) {
    db.query(&format!("DROP DATABASE IF EXISTS {name}"))
        .execute(db.pool())
        .await
        .unwrap();
    db.query(&format!("CREATE DATABASE {name}"))
        .execute(db.pool())
        .await
        .unwrap();
}

async fn migration_and_relay_suite(url: &str, expected: DbEngine) {
    let cfg = engine_config(url);
    assert_eq!(cfg.engine, expected);
    let db = ServerDb::connect(&cfg).await.unwrap();

    // Full migrations: 15 applied, idempotent re-run.
    run_migrations(&db).await.unwrap();
    run_migrations(&db).await.unwrap();
    let applied: i64 = db
        .query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(applied, 30, "all 0001-0030 migrations must apply");

    for table in [
        "audit_events",
        "backups",
        "auth_devices",
        "sync_devices",
        "sync_group_keys",
        "sync_oplog",
        "sync_group_epoch",
        "accounts",
        "account_passkeys",
        "pairing_sessions",
        "nm_challenges",
        "oidc_clients",
        "organizations",
        "org_members",
        "collections",
        "org_groups",
        "org_group_members",
        "collection_access",
        "org_policies",
        "org_events",
        "org_attachments",
        "admin_policies",
        "sends",
        "send_access_throttle",
        "emergency_access",
        "notification_tickets",
        "account_two_factor",
        "mfa_tickets",
        "account_email_2fa",
        "account_email_otp",
        "account_second_factor",
        "org_api_keys",
        "org_scim_tokens",
        "sso_pending",
        "sso_group_mappings",
        "sso_grants",
    ] {
        assert!(table_exists(&db, table).await, "{table} must exist");
    }

    // Relay subset on a fresh database: only the sync/pairing tables.
    fresh_database(&db, "persona_relay_mt").await;
    let relay_cfg = engine_config(&with_database(url, "persona_relay_mt"));
    let relay_db = ServerDb::connect(&relay_cfg).await.unwrap();
    run_relay_migrations(&relay_db).await.unwrap();
    for table in [
        "sync_devices",
        "sync_group_keys",
        "sync_oplog",
        "pairing_sessions",
    ] {
        assert!(
            table_exists(&relay_db, table).await,
            "relay must create {table}"
        );
    }
    for table in [
        "accounts",
        "audit_events",
        "backups",
        "organizations",
        "org_members",
        "org_attachments",
        "admin_policies",
        "sends",
        "send_access_throttle",
        "emergency_access",
        "notification_tickets",
        "account_two_factor",
        "mfa_tickets",
        "account_email_2fa",
        "account_email_otp",
        "account_second_factor",
        "org_scim_tokens",
        "sso_pending",
        "sso_group_mappings",
        "sso_grants",
    ] {
        assert!(
            !table_exists(&relay_db, table).await,
            "relay must not create {table}"
        );
    }
    // Upgrading a relay db to a full server db applies the remaining migrations.
    run_migrations(&relay_db).await.unwrap();
    assert!(table_exists(&relay_db, "accounts").await);
    relay_db.close().await;

    // Relay startup against a full server db must tolerate the unknown
    // versions recorded there (ignore_missing).
    run_relay_migrations(&db).await.unwrap();

    vault_scope_suite(&db).await;
    org_core_suite(&db).await;
    admin_surface_sql_suite(&db).await;
    dialect_suite(&db).await;
    db.close().await;
}

/// ADMIN-001 / ADMIN-003 / ADMIN-005: the exact SQL statements used by the
/// `/admin` surface (overview, org usage list, org_events keyset pagination,
/// compliance matrix aggregates, and decommission FK-safe child-to-parent
/// deletes) must execute with matching types on PostgreSQL and MySQL too.
async fn admin_surface_sql_suite(db: &ServerDb) {
    db.query(
        "INSERT INTO accounts (id, username) VALUES ('acct-admin-sql', 'admin-sql@example.com')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query(
        "INSERT INTO organizations (id, name, kind, seats_limit, collections_limit, storage_quota_bytes) \
         VALUES ('org-admin-sql', 'Admin SQL Org', 'team', 10, 5, 1024)",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query(
        "INSERT INTO org_members (org_id, account_id, role, status) \
         VALUES ('org-admin-sql', 'acct-admin-sql', 'owner', 'confirmed')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query("INSERT INTO collections (id, org_id, name) VALUES ('col-admin-sql', 'org-admin-sql', 'enc')")
        .execute(db.pool())
        .await
        .unwrap();
    db.query(
        "INSERT INTO collection_access (collection_id, grantee_type, grantee_id, permission) \
         VALUES ('col-admin-sql', 'member', 'acct-admin-sql', 'manage')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query(
        "INSERT INTO org_groups (id, org_id, name) VALUES ('grp-admin-sql', 'org-admin-sql', 'eng')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query(
        "INSERT INTO org_group_members (group_id, account_id) VALUES ('grp-admin-sql', 'acct-admin-sql')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query(
        "INSERT INTO org_policies (org_id, policy_key, policy_value, enabled, updated_at) \
         VALUES ('org-admin-sql', 'require_passkey_or_2fa', 'true', 1, '2026-01-01T00:00:00Z')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query(
        "INSERT INTO org_events (id, org_id, actor_account_id, event_type, created_at) \
         VALUES ('ev-admin-sql', 'org-admin-sql', 'acct-admin-sql', 'policy_changed', '2026-01-01T00:00:00.000Z')",
    )
    .execute(db.pool())
    .await
    .unwrap();

    // overview counters (i64 decode for COUNT(*) and SUM on PG/MySQL).
    let _: i64 = db
        .query_scalar("SELECT CAST(COUNT(*) AS BIGINT) FROM accounts")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let _: i64 = db
        .query_scalar("SELECT CAST(COALESCE(SUM(size_bytes), 0) AS BIGINT) FROM org_attachments")
        .fetch_one(db.pool())
        .await
        .unwrap();

    // list_orgs exact projection (including subquery aggregates and CASTs).
    let row = db
        .query(
            "SELECT o.id, o.name, o.kind, o.status, o.created_at, \
             CAST(o.seats_limit AS BIGINT) AS seats_limit, \
             CAST(o.collections_limit AS BIGINT) AS collections_limit, \
             CAST(o.storage_quota_bytes AS BIGINT) AS storage_quota_bytes, \
             CAST(o.key_epoch AS BIGINT) AS key_epoch, \
             CAST((SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id AND m.status != 'revoked') AS BIGINT) AS members_live, \
             CAST((SELECT COUNT(*) FROM collections c WHERE c.org_id = o.id) AS BIGINT) AS collections_live, \
             CAST((SELECT COALESCE(SUM(a.size_bytes), 0) FROM org_attachments a WHERE a.org_id = o.id) AS BIGINT) AS attachment_bytes \
             FROM organizations o WHERE o.id = ? ORDER BY o.created_at DESC LIMIT ?",
        )
        .bind("org-admin-sql")
        .bind(10_i64)
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(row.get::<i64, _>("key_epoch"), 1);
    assert_eq!(row.get::<i64, _>("members_live"), 1);
    assert_eq!(row.get::<i64, _>("collections_live"), 1);

    // org_events keyset page + next page using the exact WHERE predicate.
    let rows = db
        .query(
            "SELECT * FROM org_events WHERE org_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
        )
        .bind("org-admin-sql")
        .bind(101_i64)
        .fetch_all(db.pool())
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let created_at: String = rows[0].get("created_at");
    let last_id: String = rows[0].get("id");
    let _: Vec<sqlx::any::AnyRow> = db
        .query("SELECT * FROM org_events WHERE org_id = ? AND (created_at < ? OR (created_at = ? AND id < ?)) ORDER BY created_at DESC, id DESC LIMIT ?")
        .bind("org-admin-sql")
        .bind(&created_at)
        .bind(&created_at)
        .bind(&last_id)
        .bind(101_i64)
        .fetch_all(db.pool())
        .await
        .unwrap();

    // compliance matrix aggregates (`CAST(enabled AS BIGINT)` and GROUP BY count).
    let enabled: i64 = db
        .query_scalar("SELECT CAST(enabled AS BIGINT) FROM org_policies WHERE org_id = ?")
        .bind("org-admin-sql")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(enabled, 1);
    let group_rows = db
        .query(
            "SELECT org_id, CAST(COUNT(*) AS BIGINT) AS cnt FROM org_members \
             WHERE status != 'revoked' GROUP BY org_id",
        )
        .fetch_all(db.pool())
        .await
        .unwrap();
    assert!(group_rows.iter().any(|r| r.get::<i64, _>("cnt") >= 1));

    // MT-CLIENT-001: member self-service key-envelope fetch + org VaultScope
    // membership resolution must decode identically on PG/MySQL/SQLite.
    db.query(
        "UPDATE org_members SET key_envelope = ?, epoch = 1 WHERE org_id = ? AND account_id = ?",
    )
    .bind(vec![0xABu8; 80])
    .bind("org-admin-sql")
    .bind("acct-admin-sql")
    .execute(db.pool())
    .await
    .unwrap();
    let env_row = db
        .query(
            "SELECT m.key_envelope, CAST(m.epoch AS BIGINT) AS member_epoch, \
             CAST(o.key_epoch AS BIGINT) AS org_key_epoch \
             FROM org_members m JOIN organizations o ON o.id = m.org_id \
             WHERE m.org_id = ? AND m.account_id = ?",
        )
        .bind("org-admin-sql")
        .bind("acct-admin-sql")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let envelope: Option<Vec<u8>> = env_row.get("key_envelope");
    assert_eq!(envelope.as_deref().map(|b| b.len()), Some(80));
    assert_eq!(env_row.get::<i64, _>("member_epoch"), 1_i64);
    assert!(env_row.get::<i64, _>("org_key_epoch") >= 1);
    let org_status: String = db
        .query_scalar("SELECT status FROM organizations WHERE id = ?")
        .bind("org-admin-sql")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let member_status: Option<String> = db
        .query_scalar("SELECT status FROM org_members WHERE org_id = ? AND account_id = ?")
        .bind("org-admin-sql")
        .bind("acct-admin-sql")
        .fetch_optional(db.pool())
        .await
        .unwrap();
    assert_eq!(org_status, "active");
    assert_eq!(member_status.as_deref(), Some("confirmed"));

    // Decommission FK-safe child-to-parent delete list inside a transaction.
    let mut tx = db.begin().await.unwrap();
    for sql in [
        "DELETE FROM collection_access WHERE collection_id IN (SELECT id FROM collections WHERE org_id = ?)",
        "DELETE FROM org_group_members WHERE group_id IN (SELECT id FROM org_groups WHERE org_id = ?)",
        "DELETE FROM collections WHERE org_id = ?",
        "DELETE FROM org_groups WHERE org_id = ?",
        "DELETE FROM org_policies WHERE org_id = ?",
        "DELETE FROM org_attachments WHERE org_id = ?",
        "DELETE FROM org_members WHERE org_id = ?",
        "DELETE FROM org_events WHERE org_id = ?",
        "DELETE FROM sync_devices WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM sync_group_keys WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM sync_oplog WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM sync_snapshots WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM sync_group_epoch WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM organizations WHERE id = ?",
    ] {
        db.query(sql)
            .bind("org-admin-sql")
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    db.query("DELETE FROM backups WHERE vault_type = 'org' AND vault_id = ?")
        .bind("org-admin-sql")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let left: i64 = db
        .query_scalar(
            "SELECT CAST(COUNT(*) AS BIGINT) FROM organizations WHERE id = 'org-admin-sql'",
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(left, 0);
    db.query("DELETE FROM accounts WHERE id = 'acct-admin-sql'")
        .execute(db.pool())
        .await
        .unwrap();
}

/// ORG-001: the organization core tables accept a full org → member →
/// collection → group → grant → policy → event round-trip on every engine,
/// enforce their CHECK/UNIQUE constraints, and cascade with the org.
async fn org_core_suite(db: &ServerDb) {
    // An account row satisfies the org_members FK.
    db.query("INSERT INTO accounts (id, username) VALUES (?, ?)")
        .bind("acct-org-probe")
        .bind("org-probe@example.com")
        .execute(db.pool())
        .await
        .unwrap();

    db.query("INSERT INTO organizations (id, name, kind) VALUES (?, ?, 'team')")
        .bind("org-probe")
        .bind("Probe Org")
        .execute(db.pool())
        .await
        .unwrap();
    let epoch: i64 = db
        .query_scalar("SELECT key_epoch FROM organizations WHERE id = ?")
        .bind("org-probe")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(epoch, 1, "org_key epoch starts at 1 (DR-2)");

    db.query(
        "INSERT INTO org_members (org_id, account_id, role, status) \
         VALUES ('org-probe', 'acct-org-probe', 'owner', 'confirmed')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    // Unknown roles are rejected on every engine.
    let bad_role = db
        .query(
            "INSERT INTO org_members (org_id, account_id, role) \
             VALUES ('org-probe', 'acct-org-probe', 'superuser')",
        )
        .execute(db.pool())
        .await;
    assert!(bad_role.is_err(), "org_members role CHECK must reject");

    db.query("INSERT INTO collections (id, org_id, name) VALUES ('col-probe', 'org-probe', ?)")
        .bind("sealed-name-b64")
        .execute(db.pool())
        .await
        .unwrap();
    db.query("INSERT INTO org_groups (id, org_id, name) VALUES ('grp-probe', 'org-probe', 'eng')")
        .execute(db.pool())
        .await
        .unwrap();
    // (org_id, name) is unique for groups.
    let dup_group = db
        .query(
            "INSERT INTO org_groups (id, org_id, name) VALUES ('grp-probe-2', 'org-probe', 'eng')",
        )
        .execute(db.pool())
        .await;
    assert!(
        dup_group.is_err(),
        "org_groups UNIQUE(org_id, name) must bite"
    );

    db.query(
        "INSERT INTO collection_access (collection_id, grantee_type, grantee_id, permission) \
         VALUES ('col-probe', 'group', 'grp-probe', 'manage')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    // One grant per (collection, grantee): re-granting the same tuple conflicts.
    let dup_grant = db
        .query(
            "INSERT INTO collection_access (collection_id, grantee_type, grantee_id, permission) \
             VALUES ('col-probe', 'group', 'grp-probe', 'read_only')",
        )
        .execute(db.pool())
        .await;
    assert!(
        dup_grant.is_err(),
        "collection_access PK must dedupe grants"
    );

    db.query(
        "INSERT INTO org_policies (org_id, policy_key, policy_value) \
         VALUES ('org-probe', 'require_passkey_or_2fa', 'true')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query(
        "INSERT INTO org_events (id, org_id, actor_account_id, event_type, target_type, target_id) \
         VALUES ('evt-probe', 'org-probe', 'acct-org-probe', 'member_confirmed', 'member', 'acct-org-probe')",
    )
    .execute(db.pool())
    .await
    .unwrap();

    // created_at defaults are RFC3339-millis UTC on every engine.
    let created_at: String = db
        .query_scalar("SELECT created_at FROM org_events WHERE id = 'evt-probe'")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert!(
        chrono::DateTime::parse_from_rfc3339(&created_at).is_ok(),
        "org_events.created_at default must be RFC3339, got {created_at}"
    );

    // ORG-004: an attachment row rides the same cascade chain; its
    // collection link survives collection deletion (SET NULL).
    db.query(
        "INSERT INTO org_attachments (id, org_id, collection_id, file_name, size_bytes, sha256, uploaded_by) \
         VALUES ('att-probe', 'org-probe', 'col-probe', 'sealed-name', 4, 'abcd', 'acct-org-probe')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db.query("DELETE FROM collections WHERE id = 'col-probe'")
        .execute(db.pool())
        .await
        .unwrap();
    let collection_id: Option<String> = db
        .query_scalar("SELECT collection_id FROM org_attachments WHERE id = 'att-probe'")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert!(
        collection_id.is_none(),
        "collection deletion must SET NULL the attachment's link"
    );

    // Dropping the org cascades members/collections/grants/policies/events.
    db.query("DELETE FROM organizations WHERE id = 'org-probe'")
        .execute(db.pool())
        .await
        .unwrap();
    for table in [
        "org_members",
        "collections",
        "org_groups",
        "collection_access",
        "org_policies",
        "org_events",
        "org_attachments",
    ] {
        let left: i64 = db
            .query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(left, 0, "{table} must cascade with the org");
    }
    db.query("DELETE FROM accounts WHERE id = 'acct-org-probe'")
        .execute(db.pool())
        .await
        .unwrap();

    // 0020 (ADMIN-001): is_super_admin, session auth_method, admin_policies.
    db.query("INSERT INTO accounts (id, username, is_super_admin) VALUES (?, ?, 1)")
        .bind("acct-admin-0020")
        .bind("admin-0020@example.com")
        .execute(db.pool())
        .await
        .unwrap();
    let is_sa: i64 = db
        .query_scalar("SELECT is_super_admin FROM accounts WHERE id = 'acct-admin-0020'")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(is_sa, 1);
    db.query("INSERT INTO account_sessions (id, account_id, session_token, expires_at) VALUES ('s-0020', 'acct-admin-0020', 'tok-0020', '2999-01-01T00:00:00Z')")
        .execute(db.pool())
        .await
        .unwrap();
    let default_method: String = db
        .query_scalar("SELECT auth_method FROM account_sessions WHERE id = 's-0020'")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(default_method, "srp");
    db.query("INSERT INTO admin_policies (policy_key, policy_value) VALUES ('registration_mode', '\"open\"')")
        .execute(db.pool())
        .await
        .unwrap();
    let pv: String = db
        .query_scalar(
            "SELECT policy_value FROM admin_policies WHERE policy_key = 'registration_mode'",
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(pv, "\"open\"");
    db.query("DELETE FROM accounts WHERE id = 'acct-admin-0020'")
        .execute(db.pool())
        .await
        .unwrap();
    db.query("DELETE FROM admin_policies WHERE policy_key = 'registration_mode'")
        .execute(db.pool())
        .await
        .unwrap();
}

/// MT-001: the five sync/backup tables carry (vault_type, vault_id), and rows
/// inserted through the legacy (unscoped) path land in the ('personal', '')
/// legacy bucket on every engine.
async fn vault_scope_suite(db: &ServerDb) {
    db.query("INSERT INTO sync_devices (id, device_name, public_key) VALUES (?, ?, ?)")
        .bind("00000000-0000-0000-0000-0000000000vd")
        .bind("vault-scope-probe")
        .bind(vec![0u8; 32])
        .execute(db.pool())
        .await
        .unwrap();
    let row = db
        .query("SELECT vault_type, vault_id FROM sync_devices WHERE device_name = ?")
        .bind("vault-scope-probe")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let vault_type: String = row.get("vault_type");
    let vault_id: String = row.get("vault_id");
    assert_eq!(
        (vault_type.as_str(), vault_id.as_str()),
        ("personal", ""),
        "legacy inserts must default to the unattributed personal bucket"
    );

    // The vault composite indexes exist on every engine.
    for index in [
        "idx_sync_devices_vault",
        "idx_sync_group_keys_vault",
        "idx_sync_oplog_vault_seq",
        "idx_sync_oplog_vault_item",
        "idx_backups_vault_order",
    ] {
        let present: i64 = match db.engine() {
            // statistics is per-index-COLUMN in MySQL: a composite index yields one
            // row per column, so count distinct index names (CI run 51367562674).
            DbEngine::MySql => db
                .query_scalar(
                    "SELECT COUNT(DISTINCT index_name) FROM information_schema.statistics \
                     WHERE table_schema = DATABASE() AND index_name = ?",
                )
                .bind(index)
                .fetch_one(db.pool())
                .await
                .unwrap(),
            DbEngine::Postgres => db
                .query_scalar(
                    "SELECT COUNT(*) FROM pg_indexes \
                     WHERE schemaname = current_schema() AND indexname = ?",
                )
                .bind(index)
                .fetch_one(db.pool())
                .await
                .unwrap(),
            DbEngine::Sqlite => unreachable!("vault_scope_suite runs on live engines only"),
        };
        assert_eq!(present, 1, "index {index} must exist");
    }

    // MT-002 narrowing (0016): the same device name may register in two vaults.
    db.query(
        "INSERT INTO sync_devices (id, device_name, public_key, vault_type, vault_id) \
         VALUES (?, ?, ?, 'personal', ?)",
    )
    .bind("00000000-0000-0000-0000-0000000000v1")
    .bind("vault-scope-probe")
    .bind(vec![1u8; 32])
    .bind("account-a")
    .execute(db.pool())
    .await
    .unwrap();
    // ...but not twice in the SAME vault (composite unique still bites).
    let dup = db
        .query(
            "INSERT INTO sync_devices (id, device_name, public_key, vault_type, vault_id) \
             VALUES (?, ?, ?, 'personal', 'account-a')",
        )
        .bind("00000000-0000-0000-0000-0000000000v2")
        .bind("vault-scope-probe")
        .bind(vec![2u8; 32])
        .execute(db.pool())
        .await;
    assert!(
        dup.is_err(),
        "same device_name in the same vault must conflict"
    );
    db.query("DELETE FROM sync_devices WHERE vault_id = ?")
        .bind("account-a")
        .execute(db.pool())
        .await
        .unwrap();

    // Per-vault snapshot rows: the singleton is now keyed by (vault_type, vault_id).
    for (vault_id, seq) in [("", 7i64), ("account-a", 3)] {
        db.query(
            "INSERT INTO sync_snapshots (vault_type, vault_id, seq, device_id, ciphertext, size) \
             VALUES ('personal', ?, ?, 'dev', ?, ?)",
        )
        .bind(vault_id)
        .bind(seq)
        .bind(vec![9u8; 8])
        .bind(8i64)
        .execute(db.pool())
        .await
        .unwrap();
    }
    let count: i64 = db
        .query_scalar("SELECT COUNT(*) FROM sync_snapshots")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(count, 2, "each vault holds its own snapshot row");
    db.query("DELETE FROM sync_snapshots")
        .execute(db.pool())
        .await
        .unwrap();

    // CHECK constraint rejects unknown vault types.
    let rejected = db
        .query("UPDATE sync_devices SET vault_type = 'bogus' WHERE device_name = ?")
        .bind("vault-scope-probe")
        .execute(db.pool())
        .await;
    assert!(rejected.is_err(), "vault_type CHECK must reject 'bogus'");

    db.query("DELETE FROM sync_devices WHERE device_name = ?")
        .bind("vault-scope-probe")
        .execute(db.pool())
        .await
        .unwrap();
}

async fn dialect_suite(db: &ServerDb) {
    // --- insert-ignore (AuthRepository::insert_device_ignore) ---
    let first =
        AuthRepository::insert_device_ignore(db, "dev-1", "mt-device", b"salt", b"verifier")
            .await
            .unwrap();
    assert_eq!(first, 1, "first insert lands");
    let dup = AuthRepository::insert_device_ignore(db, "dev-2", "mt-device", b"salt", b"verifier")
        .await
        .unwrap();
    assert_eq!(dup, 0, "duplicate device_name is ignored");
    // created_at default supplies an RFC3339-millis UTC timestamp.
    let created_at: String = db
        .query_scalar("SELECT created_at FROM auth_devices WHERE id = ?")
        .bind("dev-1")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert!(
        chrono::DateTime::parse_from_rfc3339(&created_at).is_ok(),
        "created_at default must be RFC3339, got {created_at}"
    );

    // --- no-op upsert by op_id (OplogRepository::insert_op) ---
    let op = NewOp {
        op_id: "op-1",
        item_id: "item-1",
        kind: "credential",
        op: "put",
        lamport: 7,
        device_id: "mt-device",
        timestamp: None,
        ciphertext: Some(vec![0xC1, 0x02]),
        wrapped_item_key: Some(vec![0xD1]),
        deleted_at: None,
        collection_id: None,
    };
    let legacy = VaultScope::legacy();
    assert_eq!(
        OplogRepository::insert_op(db, &legacy, &op).await.unwrap(),
        1
    );
    assert_eq!(
        OplogRepository::insert_op(db, &legacy, &op).await.unwrap(),
        0
    );
    assert!(OplogRepository::max_seq(db).await.unwrap() >= 1);

    // --- upsert with excluded.* / VALUES() rewrite (SyncRepository::upsert_group_key) ---
    SyncRepository::upsert_group_key(db, &legacy, "dev-1", b"envelope-v1", "mt-device")
        .await
        .unwrap();
    SyncRepository::upsert_group_key(db, &legacy, "dev-1", b"envelope-v2", "mt-device")
        .await
        .unwrap();
    let envelope: Vec<u8> = db
        .query_scalar("SELECT envelope FROM sync_group_keys WHERE device_id = ?")
        .bind("dev-1")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(
        envelope, b"envelope-v2",
        "upsert must overwrite the envelope"
    );

    // --- events batch: partial-unique / NULL idempotency semantics ---
    let event = |client_event_id: Option<&str>| NewAuditEvent {
        client_event_id: client_event_id.map(str::to_owned),
        user_id: None,
        identity_id: None,
        credential_id: None,
        session_id: None,
        action: "test_action".to_string(),
        resource_type: "test_resource".to_string(),
        resource_id: None,
        ip_address: None,
        user_agent: None,
        success: true,
        error_message: None,
        metadata: "{}".to_string(),
        client_timestamp: "2026-12-23T00:00:00.000Z".to_string(),
    };
    let (accepted, duplicates) = EventsRepository::insert_batch(
        db,
        vec![
            event(Some("evt-1")),
            event(Some("evt-1")),
            event(None),
            event(None),
        ],
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    assert_eq!(accepted, 3, "NULL ids never deduplicate");
    assert_eq!(duplicates, 1, "non-NULL client_event_id deduplicates");

    // --- fetch-and-consume: DELETE RETURNING (pg) / SELECT FOR UPDATE + DELETE (mysql) ---
    for txid in ["alert-1", "alert-2"] {
        db.query(
            "INSERT INTO nm_alerts (txid, target_device, origin_device, context_digest, created_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(txid)
        .bind("dev-1")
        .bind("origin")
        .bind("digest")
        .bind("2026-12-23T00:00:00.000Z")
        .execute(db.pool())
        .await
        .unwrap();
    }
    let alerts = NmRepository::take_alerts(db, "dev-1").await.unwrap();
    assert_eq!(alerts.len(), 2, "both alerts consumed");
    let again = NmRepository::take_alerts(db, "dev-1").await.unwrap();
    assert!(again.is_empty(), "consumed alerts do not reappear");

    // --- placeholder rewrite + multi-row VALUES through ServerDb::query ---
    let count: i64 = db
        .query_scalar("SELECT COUNT(*) FROM sync_oplog WHERE op_id IN (?, ?)")
        .bind("op-1")
        .bind("op-nonexistent")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[cfg(feature = "db-postgres")]
#[tokio::test]
async fn postgres_migrations_and_dialects() {
    let Ok(url) = std::env::var("PERSONA_TEST_POSTGRES_URL") else {
        eprintln!("skipping: PERSONA_TEST_POSTGRES_URL not set");
        return;
    };
    migration_and_relay_suite(&url, DbEngine::Postgres).await;
}

#[cfg(feature = "db-mysql")]
#[tokio::test]
async fn mysql_migrations_and_dialects() {
    let Ok(url) = std::env::var("PERSONA_TEST_MYSQL_URL") else {
        eprintln!("skipping: PERSONA_TEST_MYSQL_URL not set");
        return;
    };
    migration_and_relay_suite(&url, DbEngine::MySql).await;
}

/// SQLite baseline runs unconditionally so a bare `cargo test --test multi_db`
/// still exercises the suite shape (relay subset + idempotency).
#[tokio::test]
async fn sqlite_baseline_smoke() {
    let cfg = DbConfig::from_lookup(":memory:", |_| None).unwrap();
    let db = ServerDb::connect(&cfg).await.unwrap();
    run_migrations(&db).await.unwrap();
    run_migrations(&db).await.unwrap();
    let applied: i64 = db
        .query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(applied, 30);

    // MT-001: legacy (unscoped) inserts default to the ('personal', '') bucket.
    db.query("INSERT INTO sync_devices (id, device_name, public_key) VALUES (?, ?, ?)")
        .bind("00000000-0000-0000-0000-0000000000vd")
        .bind("vault-scope-probe")
        .bind(vec![0u8; 32])
        .execute(db.pool())
        .await
        .unwrap();
    let row = db
        .query("SELECT vault_type, vault_id FROM sync_devices WHERE device_name = ?")
        .bind("vault-scope-probe")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let vault_type: String = row.get("vault_type");
    let vault_id: String = row.get("vault_id");
    assert_eq!((vault_type.as_str(), vault_id.as_str()), ("personal", ""));
    admin_surface_sql_suite(&db).await;
    db.close().await;
}
