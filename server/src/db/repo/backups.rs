use sqlx::any::AnyRow;
use sqlx::Row;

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

pub struct BackupsRepository;

impl BackupsRepository {
    pub async fn latest_for_device(
        db: &ServerDb,
        device_name: &str,
    ) -> Result<Option<BackupRow>, sqlx::Error> {
        let row = db
            .query(
                "SELECT id, device_name, size_bytes, sha256, created_at \
                 FROM backups WHERE device_name = ?1 ORDER BY created_at_ms DESC, id DESC LIMIT 1",
            )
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

    pub async fn insert(db: &ServerDb, meta: &BackupInsert<'_>) -> Result<(), sqlx::Error> {
        db.query(
            "INSERT INTO backups \
             (id, device_name, size_bytes, sha256, content_path, created_at, created_at_ms) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(meta.id)
        .bind(meta.device_name)
        .bind(meta.size_bytes)
        .bind(meta.sha256)
        .bind(meta.content_path)
        .bind(meta.created_at)
        .bind(meta.created_at_ms)
        .execute(db.pool())
        .await?;
        Ok(())
    }

    pub async fn count(db: &ServerDb) -> Result<i64, sqlx::Error> {
        db.query_scalar("SELECT COUNT(*) FROM backups")
            .fetch_one(db.pool())
            .await
    }

    pub async fn oldest(db: &ServerDb, limit: i64) -> Result<Vec<(String, String)>, sqlx::Error> {
        let rows = db
            .query(
                "SELECT id, content_path FROM backups ORDER BY created_at_ms ASC, id ASC LIMIT ?",
            )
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
        cursor: Option<(i64, &str)>,
        limit: u32,
    ) -> Result<Vec<AnyRow>, sqlx::Error> {
        const COLUMNS: &str = "id, device_name, size_bytes, sha256, created_at, created_at_ms";
        let query = if db.engine() == DbEngine::MySql {
            let sql = format!(
                "SELECT {COLUMNS} FROM backups \
                 WHERE (? IS NULL OR (created_at_ms, id) < (?, ?)) \
                 ORDER BY created_at_ms DESC, id DESC \
                 LIMIT ?"
            );
            let mut q = db.query(&sql);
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
                 WHERE (?1 IS NULL OR (created_at_ms, id) < (?1, ?2)) \
                 ORDER BY created_at_ms DESC, id DESC \
                 LIMIT ?3"
            );
            db.query(&sql)
                .bind(cursor.map(|(ms, _)| ms))
                .bind(cursor.map(|(_, id)| id))
                .bind(i64::from(limit) + 1)
        };
        query.fetch_all(db.pool()).await
    }

    pub async fn find_by_id(db: &ServerDb, id: &str) -> Result<Option<AnyRow>, sqlx::Error> {
        db.query("SELECT size_bytes, sha256, content_path FROM backups WHERE id = ?")
            .bind(id)
            .fetch_optional(db.pool())
            .await
    }

    pub async fn delete_by_id(db: &ServerDb, id: &str) -> Result<(), sqlx::Error> {
        db.query("DELETE FROM backups WHERE id = ?")
            .bind(id)
            .execute(db.pool())
            .await?;
        Ok(())
    }
}
