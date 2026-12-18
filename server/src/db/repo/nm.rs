use sqlx::Row;

use crate::db::ServerDb;

pub struct NmAlertRow {
    pub txid: String,
    pub origin_device: String,
    pub context_digest: String,
    pub created_at: String,
}

pub struct NmRepository;

impl NmRepository {
    pub async fn upsert_device_key(
        db: &ServerDb,
        device: &str,
        verify_key: &str,
        enrolled_at: &str,
    ) -> Result<(), sqlx::Error> {
        let sql = db.dialect().upsert_stmt(
            "nm_device_keys",
            "device, verify_key, enrolled_at",
            "?, ?, ?",
            "device",
            "verify_key = excluded.verify_key, enrolled_at = excluded.enrolled_at",
        );
        db.query(&sql)
            .bind(device)
            .bind(verify_key)
            .bind(enrolled_at)
            .execute(db.pool())
            .await?;
        Ok(())
    }

    pub async fn reset_throttle(
        db: &ServerDb,
        device: &str,
        silence_until: &str,
        updated_at: &str,
    ) -> Result<(), sqlx::Error> {
        let sql = db.dialect().upsert_stmt(
            "nm_throttle",
            "device, consecutive_denials, silence_until, updated_at",
            "?, 0, ?, ?",
            "device",
            "consecutive_denials = 0, silence_until = excluded.silence_until, updated_at = excluded.updated_at",
        );
        db.query(&sql)
            .bind(device)
            .bind(silence_until)
            .bind(updated_at)
            .execute(db.pool())
            .await?;
        Ok(())
    }

    pub async fn bump_throttle(
        db: &ServerDb,
        device: &str,
        consecutive_denials: i64,
        updated_at: &str,
    ) -> Result<(), sqlx::Error> {
        let sql = db.dialect().upsert_stmt(
            "nm_throttle",
            "device, consecutive_denials, silence_until, updated_at",
            "?, ?, NULL, ?",
            "device",
            "consecutive_denials = excluded.consecutive_denials, updated_at = excluded.updated_at",
        );
        db.query(&sql)
            .bind(device)
            .bind(consecutive_denials)
            .bind(updated_at)
            .execute(db.pool())
            .await?;
        Ok(())
    }

    /// Fetch-and-consume panic alerts for `target_device` (mailbox semantics).
    pub async fn take_alerts(
        db: &ServerDb,
        target_device: &str,
    ) -> Result<Vec<NmAlertRow>, sqlx::Error> {
        if db.dialect().supports_delete_returning() {
            return Ok(db
                .query(
                    "DELETE FROM nm_alerts
                     WHERE id IN (SELECT id FROM nm_alerts WHERE target_device = ?)
                     RETURNING txid, origin_device, context_digest, created_at",
                )
                .bind(target_device)
                .fetch_all(db.pool())
                .await?
                .into_iter()
                .map(|row| NmAlertRow {
                    txid: row.get("txid"),
                    origin_device: row.get("origin_device"),
                    context_digest: row.get("context_digest"),
                    created_at: row.get("created_at"),
                })
                .collect());
        }

        let mut tx = db.begin().await?;
        let rows: Vec<NmAlertRow> = db
            .query(
                "SELECT txid, origin_device, context_digest, created_at
                 FROM nm_alerts WHERE target_device = ? ORDER BY id ASC FOR UPDATE",
            )
            .bind(target_device)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(|row| NmAlertRow {
                txid: row.get("txid"),
                origin_device: row.get("origin_device"),
                context_digest: row.get("context_digest"),
                created_at: row.get("created_at"),
            })
            .collect();
        db.query("DELETE FROM nm_alerts WHERE target_device = ?")
            .bind(target_device)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(rows)
    }
}
