use sqlx::any::AnyRow;
use sqlx::Row;

use crate::auth::VaultScope;
use crate::db::{DbEngine, ServerDb};

pub struct BackupRow {
    pub id: String,
    pub device_name: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub created_at: String,
}

pub struct BackupInsert<'a> {
    pub id: &'a str,
    pub device_name: &'a str,
    pub size_bytes: i64,
    pub sha256: &'a str,
    pub content_path: &'a str,
    pub created_at: &'a str,
    pub created_at_ms: i64,
}

/// Every query is scoped to one vault (MT-002): a backup row is only ever visible
/// to the vault it was uploaded into — cross-vault ids 404 by construction.
pub struct BackupsRepository;

impl BackupsRepository {
    pub async fn latest_for_device(
        db: &ServerDb,
        vault: &VaultScope,
        device_name: &str,
    ) -> Result<Option<BackupRow>, sqlx::Error> {
        let row = db
            .query(
                "SELECT id, device_name, size_bytes, sha256, created_at \
                 FROM backups \
                 WHERE vault_type = ?1 AND vault_id = ?2 AND device_name = ?3 \
                 ORDER BY created_at_ms DESC, id DESC LIMIT 1",
            )
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .bind(device_name)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|r| BackupRow {
            id: r.get("id"),
            device_name: r.get("device_name"),
            size_bytes: r.get("size_bytes"),
            sha256: r.get("sha256"),
            created_at: r.get("created_at"),
        }))
    }

    pub async fn insert(
        db: &ServerDb,
        vault: &VaultScope,
        meta: &BackupInsert<'_>,
    ) -> Result<(), sqlx::Error> {
        db.query(
            "INSERT INTO backups \
             (id, device_name, size_bytes, sha256, content_path, created_at, created_at_ms, vault_type, vault_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(meta.id)
        .bind(meta.device_name)
        .bind(meta.size_bytes)
        .bind(meta.sha256)
        .bind(meta.content_path)
        .bind(meta.created_at)
        .bind(meta.created_at_ms)
        .bind(&vault.vault_type)
        .bind(&vault.vault_id)
        .execute(db.pool())
        .await?;
        Ok(())
    }

    /// Per-vault version count (retention is enforced within the uploading vault).
    pub async fn count(db: &ServerDb, vault: &VaultScope) -> Result<i64, sqlx::Error> {
        db.query_scalar("SELECT COUNT(*) FROM backups WHERE vault_type = ? AND vault_id = ?")
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .fetch_one(db.pool())
            .await
    }

    pub async fn oldest(
        db: &ServerDb,
        vault: &VaultScope,
        limit: i64,
    ) -> Result<Vec<(String, String)>, sqlx::Error> {
        let rows = db
            .query(
                "SELECT id, content_path FROM backups \
                 WHERE vault_type = ? AND vault_id = ? \
                 ORDER BY created_at_ms ASC, id ASC LIMIT ?",
            )
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .bind(limit)
            .fetch_all(db.pool())
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.get("id"), r.get("content_path")))
            .collect())
    }

    pub async fn list_page(
        db: &ServerDb,
        vault: &VaultScope,
        cursor: Option<(i64, &str)>,
        limit: u32,
    ) -> Result<Vec<AnyRow>, sqlx::Error> {
        const COLUMNS: &str = "id, device_name, size_bytes, sha256, created_at, created_at_ms";
        let query = if db.engine() == DbEngine::MySql {
            let sql = format!(
                "SELECT {COLUMNS} FROM backups \
                 WHERE vault_type = ? AND vault_id = ? \
                 AND (? IS NULL OR (created_at_ms, id) < (?, ?)) \
                 ORDER BY created_at_ms DESC, id DESC \
                 LIMIT ?"
            );
            let mut q = db.query(&sql);
            q = q.bind(&vault.vault_type).bind(&vault.vault_id);
            for _ in 0..2 {
                q = q.bind(cursor.map(|(ms, _)| ms));
            }
            for _ in 0..2 {
                q = q.bind(cursor.map(|(_, id)| id));
            }
            q.bind(i64::from(limit) + 1)
        } else {
            let sql = format!(
                "SELECT {COLUMNS} FROM backups \
                 WHERE vault_type = ?1 AND vault_id = ?2 \
                 AND (?3 IS NULL OR (created_at_ms, id) < (?3, ?4)) \
                 ORDER BY created_at_ms DESC, id DESC \
                 LIMIT ?5"
            );
            db.query(&sql)
                .bind(&vault.vault_type)
                .bind(&vault.vault_id)
                .bind(cursor.map(|(ms, _)| ms))
                .bind(cursor.map(|(_, id)| id))
                .bind(i64::from(limit) + 1)
        };
        query.fetch_all(db.pool()).await
    }

    pub async fn find_by_id(
        db: &ServerDb,
        vault: &VaultScope,
        id: &str,
    ) -> Result<Option<AnyRow>, sqlx::Error> {
        db.query(
            "SELECT size_bytes, sha256, content_path FROM backups \
             WHERE vault_type = ? AND vault_id = ? AND id = ?",
        )
        .bind(&vault.vault_type)
        .bind(&vault.vault_id)
        .bind(id)
        .fetch_optional(db.pool())
        .await
    }

    pub async fn delete_by_id(
        db: &ServerDb,
        vault: &VaultScope,
        id: &str,
    ) -> Result<(), sqlx::Error> {
        db.query("DELETE FROM backups WHERE vault_type = ? AND vault_id = ? AND id = ?")
            .bind(&vault.vault_type)
            .bind(&vault.vault_id)
            .bind(id)
            .execute(db.pool())
            .await?;
        Ok(())
    }
}
