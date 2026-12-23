use sqlx::Row;

use crate::auth::VaultScope;
use crate::db::{DbEngine, Dialect, ServerDb};

pub enum PutSnapshotOutcome {
    Stored { pruned_ops: u64 },
    BehindWaterLevel,
}

pub struct SyncRepository;

impl SyncRepository {
    /// Upsert a device's group-key envelope within its vault (MT-002). The conflict
    /// target stays `device_id` (a server-assigned UUID, globally unique); the vault
    /// columns ride along so per-vault listings can filter without a join.
    pub async fn upsert_group_key(
        db: &ServerDb,
        vault: &VaultScope,
        device_id: &str,
        envelope: &[u8],
        sealed_by: &str,
    ) -> Result<(), sqlx::Error> {
        let sql = db.dialect().upsert_stmt(
            "sync_group_keys",
            "device_id, envelope, sealed_by, created_at, vault_type, vault_id",
            "?, ?, ?, ?, ?, ?",
            "device_id",
            "envelope = excluded.envelope, sealed_by = excluded.sealed_by, created_at = excluded.created_at, vault_type = excluded.vault_type, vault_id = excluded.vault_id",
        );
        db.query(&sql)
            .bind(device_id)
            .bind(envelope)
            .bind(sealed_by)
            .bind(Dialect::now_rfc3339())
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .execute(db.pool())
            .await?;
        Ok(())
    }

    /// Writes the vault's snapshot and compacts covered oplog rows of the same vault
    /// in one transaction, gated on a monotonically non-decreasing `seq` (MT-002:
    /// the singleton is now per-vault — PRIMARY KEY (vault_type, vault_id)).
    pub async fn put_snapshot(
        db: &ServerDb,
        vault: &VaultScope,
        seq: i64,
        device_id: &str,
        ciphertext: &[u8],
    ) -> Result<PutSnapshotOutcome, sqlx::Error> {
        let mut tx = db.begin().await?;

        if db.engine() == DbEngine::MySql {
            // MySQL's ON DUPLICATE KEY UPDATE has no WHERE gate: lock the vault's
            // row first, compare the water level, then upsert + compact.
            let existing: Option<i64> = db
                .query_scalar(
                    "SELECT seq FROM sync_snapshots \
                     WHERE vault_type = ? AND vault_id = ? FOR UPDATE",
                )
                .bind(&vault.vault_type)
                .bind(&vault.vault_id)
                .fetch_optional(&mut *tx)
                .await?;
            if existing.is_some_and(|stored| seq < stored) {
                tx.rollback().await?;
                return Ok(PutSnapshotOutcome::BehindWaterLevel);
            }
            let now = Dialect::now_rfc3339();
            db.query(
                "INSERT INTO sync_snapshots (vault_type, vault_id, seq, device_id, ciphertext, size, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                    seq = VALUES(seq),
                    device_id = VALUES(device_id),
                    ciphertext = VALUES(ciphertext),
                    size = VALUES(size),
                    created_at = VALUES(created_at)",
            )
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .bind(seq)
            .bind(device_id)
            .bind(ciphertext)
            .bind(ciphertext.len() as i64)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        } else {
            let upsert = db
                .query(
                    "INSERT INTO sync_snapshots (vault_type, vault_id, seq, device_id, ciphertext, size)
                     VALUES (?, ?, ?, ?, ?, ?)
                     ON CONFLICT(vault_type, vault_id) DO UPDATE SET
                        seq = excluded.seq,
                        device_id = excluded.device_id,
                        ciphertext = excluded.ciphertext,
                        size = excluded.size,
                        created_at = excluded.created_at
                     WHERE excluded.seq >= sync_snapshots.seq",
                )
                .bind(&vault.vault_type)
                .bind(&vault.vault_id)
                .bind(seq)
                .bind(device_id)
                .bind(ciphertext)
                .bind(ciphertext.len() as i64)
                .execute(&mut *tx)
                .await?;
            if upsert.rows_affected() != 1 {
                tx.rollback().await?;
                return Ok(PutSnapshotOutcome::BehindWaterLevel);
            }
        }

        let pruned = db
            .query("DELETE FROM sync_oplog WHERE vault_type = ? AND vault_id = ? AND seq <= ?")
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .bind(seq)
            .execute(&mut *tx)
            .await?;
        let pruned_ops = pruned.rows_affected();
        tx.commit().await?;
        Ok(PutSnapshotOutcome::Stored { pruned_ops })
    }

    /// Head water level within `vault` = max(oplog max seq, stored snapshot seq)
    /// (MT-002 cursor isolation: never computed across vaults).
    pub async fn status_head_seq(db: &ServerDb, vault: &VaultScope) -> Result<i64, sqlx::Error> {
        db.query_scalar(
            "SELECT MAX(m) FROM (
                 SELECT COALESCE(MAX(seq), 0) AS m FROM sync_oplog
                 WHERE vault_type = ? AND vault_id = ?
                 UNION ALL
                 SELECT seq FROM sync_snapshots
                 WHERE vault_type = ? AND vault_id = ?
             )",
        )
        .bind(&vault.vault_type)
        .bind(&vault.vault_id)
        .bind(&vault.vault_type)
        .bind(&vault.vault_id)
        .fetch_one(db.pool())
        .await
    }

    pub async fn get_snapshot_row(
        db: &ServerDb,
        vault: &VaultScope,
    ) -> Result<Option<(i64, String, Vec<u8>, String)>, sqlx::Error> {
        let row = db
            .query(
                "SELECT seq, device_id, ciphertext, created_at FROM sync_snapshots \
                 WHERE vault_type = ? AND vault_id = ?",
            )
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|r| {
            (
                r.get("seq"),
                r.get("device_id"),
                r.get("ciphertext"),
                r.get("created_at"),
            )
        }))
    }
}
