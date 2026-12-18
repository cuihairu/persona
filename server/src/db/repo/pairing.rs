use sqlx::Row;

use crate::db::ServerDb;

pub struct PairingMessageRow {
    pub id: i64,
    pub payload: Vec<u8>,
}

pub struct PairingRepository;

impl PairingRepository {
    /// Atomically consumes pending messages for `(session_id, direction)`.
    ///
    /// SQLite and PostgreSQL use `DELETE ... RETURNING` in one statement; MySQL
    /// (which lacks `DELETE ... RETURNING`) locks the selected rows with
    /// `SELECT ... FOR UPDATE` inside a transaction and deletes them before commit.
    pub async fn take_messages(
        db: &ServerDb,
        session_id: &str,
        direction: &str,
    ) -> Result<Vec<PairingMessageRow>, sqlx::Error> {
        if db.dialect().supports_delete_returning() {
            let mut rows: Vec<PairingMessageRow> = db
                .query(
                    "DELETE FROM pairing_messages
                     WHERE id IN (
                         SELECT id FROM pairing_messages
                         WHERE session_id = ? AND direction = ?
                     )
                     RETURNING id, payload",
                )
                .bind(session_id)
                .bind(direction)
                .fetch_all(db.pool())
                .await?
                .into_iter()
                .map(|row| PairingMessageRow {
                    id: row.get("id"),
                    payload: row.get("payload"),
                })
                .collect();
            rows.sort_by_key(|row| row.id);
            return Ok(rows);
        }

        let mut tx = db.begin().await?;
        let mut rows: Vec<PairingMessageRow> = db
            .query(
                "SELECT id, payload FROM pairing_messages
                 WHERE session_id = ? AND direction = ?
                 ORDER BY id ASC
                 FOR UPDATE",
            )
            .bind(session_id)
            .bind(direction)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(|row| PairingMessageRow {
                id: row.get("id"),
                payload: row.get("payload"),
            })
            .collect();
        db.query("DELETE FROM pairing_messages WHERE session_id = ? AND direction = ?")
            .bind(session_id)
            .bind(direction)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        rows.sort_by_key(|row| row.id);
        Ok(rows)
    }
}
