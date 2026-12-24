use sqlx::any::AnyRow;

use crate::auth::VaultScope;
use crate::db::{DbEngine, Dialect, ServerDb};

pub struct NewOp<'a> {
    pub op_id: &'a str,
    pub item_id: &'a str,
    pub kind: &'a str,
    pub op: &'a str,
    pub lamport: i64,
    pub device_id: &'a str,
    pub timestamp: Option<&'a str>,
    pub ciphertext: Option<Vec<u8>>,
    pub wrapped_item_key: Option<Vec<u8>>,
    /// ORG-004 / DR-11 Trash marker (RFC 3339 text): `Some` only on the `put`
    /// ops that soft-delete an item while retaining its ciphertext, so the
    /// marker can round-trip to every other device. Never participates in the
    /// `(seq, op_id)` relay order — the relay only stores and forwards.
    pub deleted_at: Option<&'a str>,
    /// Organization collection binding (UUID text): the server-side RBAC
    /// scope of the item, carried as opaque routing metadata (never content).
    pub collection_id: Option<&'a str>,
}

pub struct OplogRepository;

impl OplogRepository {
    /// Idempotent insert by `(vault_type, vault_id, op_id)` (MT-002 per-vault dedup
    /// key); returns 1 when newly appended, 0 on duplicate.
    pub async fn insert_op(
        db: &ServerDb,
        vault: &VaultScope,
        op: &NewOp<'_>,
    ) -> Result<u64, sqlx::Error> {
        let sql = db.dialect().insert_do_nothing_stmt(
            "sync_oplog",
            "op_id, item_id, kind, op, lamport, device_id, timestamp, ciphertext, wrapped_item_key, deleted_at, collection_id, vault_type, vault_id",
            "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?",
            "op_id",
        );
        let result = db
            .query(&sql)
            .bind(op.op_id)
            .bind(op.item_id)
            .bind(op.kind)
            .bind(op.op)
            .bind(op.lamport)
            .bind(op.device_id)
            .bind(op.timestamp)
            .bind(op.ciphertext.as_deref())
            .bind(op.wrapped_item_key.as_deref())
            .bind(op.deleted_at)
            .bind(op.collection_id)
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .execute(db.pool())
            .await;
        // MySQL emits a plain INSERT (see Dialect::insert_do_nothing_stmt): a
        // duplicate op_id arrives as a unique-violation error and maps to the
        // same 0-rows no-op the other engines report in SQL.
        match result {
            Ok(done) => Ok(done.rows_affected()),
            Err(error)
                if db.engine() == DbEngine::MySql && Dialect::is_unique_violation(&error) =>
            {
                Ok(0)
            }
            Err(error) => Err(error),
        }
    }

    /// Pull one page strictly within `vault` (MT-002 cursor isolation).
    pub async fn pull_page(
        db: &ServerDb,
        vault: &VaultScope,
        cursor: Option<(i64, &str)>,
        limit: u32,
    ) -> Result<Vec<AnyRow>, sqlx::Error> {
        const COLUMNS: &str = "seq, op_id, item_id, kind, op, lamport, device_id, timestamp, \
             ciphertext, wrapped_item_key, deleted_at, collection_id";
        let query = if db.engine() == DbEngine::MySql {
            let sql = format!(
                "SELECT {COLUMNS} FROM sync_oplog \
                 WHERE vault_type = ? AND vault_id = ? \
                 AND (? IS NULL OR (seq, op_id) > (?, ?)) \
                 ORDER BY seq ASC, op_id ASC \
                 LIMIT ?"
            );
            let mut q = db.query(&sql);
            q = q.bind(&vault.vault_type).bind(&vault.vault_id);
            for _ in 0..2 {
                q = q.bind(cursor.map(|(seq, _)| seq));
            }
            for _ in 0..2 {
                q = q.bind(cursor.map(|(_, id)| id));
            }
            q.bind(i64::from(limit) + 1)
        } else {
            let sql = format!(
                "SELECT {COLUMNS} FROM sync_oplog \
                 WHERE vault_type = ?1 AND vault_id = ?2 \
                 AND (?3 IS NULL OR (seq, op_id) > (?3, ?4)) \
                 ORDER BY seq ASC, op_id ASC \
                 LIMIT ?5"
            );
            db.query(&sql)
                .bind(&vault.vault_type)
                .bind(&vault.vault_id)
                .bind(cursor.map(|(seq, _)| seq))
                .bind(cursor.map(|(_, id)| id))
                .bind(i64::from(limit) + 1)
        };
        query.fetch_all(db.pool()).await
    }

    pub async fn prune_before(db: &ServerDb, cutoff_rfc3339: &str) -> Result<u64, sqlx::Error> {
        let done = db
            .query("DELETE FROM sync_oplog WHERE received_at < ?")
            .bind(cutoff_rfc3339)
            .execute(db.pool())
            .await?;
        Ok(done.rows_affected())
    }

    /// Global max seq across ALL vaults — instance-level observability only; the
    /// per-vault head water level lives in `SyncRepository::status_head_seq`.
    pub async fn max_seq(db: &ServerDb) -> Result<i64, sqlx::Error> {
        db.query_scalar("SELECT COALESCE(MAX(seq), 0) FROM sync_oplog")
            .fetch_one(db.pool())
            .await
    }
}
