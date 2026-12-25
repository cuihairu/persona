//! MT-RT-001a (DR-9) notification hub ticket repository.
//!
//! The `notification_tickets` table backs the WebSocket handshake credential:
//! `POST /api/v1/notifications/ticket` exchanges an account Bearer for a
//! short-lived, single-use ticket. Mirrors the `oidc_access_tokens` storage
//! discipline — only the SHA-256 of the opaque secret is persisted, and the
//! plaintext travels solely in the issuing response and the upgrade request.
//!
//! Zero-knowledge boundary: this table holds routing metadata only. It carries
//! no vault content, no key material and no credential the client would not
//! already have sent.

use crate::db::ServerDb;

pub struct NotificationTicketsRepository;

impl NotificationTicketsRepository {
    /// Issues a ticket bound to `account_id`. The plaintext is never stored;
    /// the caller keeps it and hands it to the upgrade request.
    pub async fn issue(
        db: &ServerDb,
        ticket_hash: &str,
        account_id: &str,
        expires_at: &str,
    ) -> Result<(), sqlx::Error> {
        db.query(
            "INSERT INTO notification_tickets (ticket_hash, account_id, expires_at) \
             VALUES (?, ?, ?)",
        )
        .bind(ticket_hash)
        .bind(account_id)
        .bind(expires_at)
        .execute(db.pool())
        .await?;
        Ok(())
    }

    /// One-shot claim of an unexpired ticket, returning the bound account id.
    ///
    /// The conditional `UPDATE` is the single-use gate: at most one concurrent
    /// caller can set `consumed_at`, so two simultaneous upgrades with the same
    /// ticket cannot both be admitted — the loser sees 0 affected rows.
    pub async fn redeem(
        db: &ServerDb,
        ticket_hash: &str,
        now: &str,
    ) -> Result<Option<String>, sqlx::Error> {
        let mut tx = db.begin().await?;
        let claimed = db
            .query(
                "UPDATE notification_tickets SET consumed_at = ? \
                 WHERE ticket_hash = ? AND consumed_at IS NULL AND expires_at > ?",
            )
            .bind(now)
            .bind(ticket_hash)
            .bind(now)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if claimed != 1 {
            // Expired, already spent, or unknown — all look alike (fail closed,
            // no existence oracle) and the transaction is rolled back.
            tx.rollback().await?;
            return Ok(None);
        }
        let account_id: Option<String> = db
            .query_scalar("SELECT account_id FROM notification_tickets WHERE ticket_hash = ?")
            .bind(ticket_hash)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(account_id)
    }

    /// Drops tickets that expired more than `retention_secs` ago. The caller
    /// owns the sweep cadence; a missing sweep costs disk, never security.
    pub async fn prune_expired(db: &ServerDb, older_than: &str) -> Result<u64, sqlx::Error> {
        let done = db
            .query("DELETE FROM notification_tickets WHERE expires_at < ?")
            .bind(older_than)
            .execute(db.pool())
            .await?;
        Ok(done.rows_affected())
    }
}
