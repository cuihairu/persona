//! MT-RT-001c (DR-10) server-side TOTP 2FA repositories.
//!
//! Two tables back this surface (migration 0025, all three dialects):
//!
//! - `account_two_factor` — one row per account. The TOTP shared secret is
//!   stored **encrypted** (`secret_ciphertext` = 12-byte AES-GCM nonce followed
//!   by the ciphertext with its tag): the server must be able to recover the
//!   secret because it computes the code, so there is no hash-only option.
//!   `enabled_at IS NULL` means enrolled-but-unverified; `last_step` is the
//!   replay guard.
//! - `mfa_tickets` — the single-use challenge ticket issued by SRP verify when a
//!   second factor is outstanding. Mirrors the `notification_tickets`
//!   discipline: only the SHA-256 of the opaque value is persisted, one-shot
//!   conditional `UPDATE ... WHERE consumed_at IS NULL AND expires_at > ?`.
//!
//! Zero-knowledge boundary: both tables hold account-authentication metadata
//! only. They carry no vault content, no key envelope and no material the
//! client would not already have presented.
//!
//! Trust boundary (stated, inherent): a party holding both the server secret
//! key (`PERSONA_SERVER_SECRET_KEY`) and the database can defeat 2FA by
//! computing codes itself. That is the nature of server-side TOTP; it does not
//! touch the vault zero-knowledge boundary, which remains client-held.

use sqlx::Row;

use crate::db::ServerDb;

/// A stored `account_two_factor` row. The secret stays encrypted here — it is
/// decrypted in memory only by the code-comparison paths and never leaves the
/// process.
#[derive(Debug, Clone)]
pub struct TotpRow {
    pub issuer: String,
    pub account_name: String,
    pub algorithm: String,
    pub digits: u8,
    pub period: u32,
    pub secret_ciphertext: Option<Vec<u8>>,
    /// `Some(..)` when the pending secret has been confirmed and the row is a
    /// live second factor.
    pub enabled_at: Option<String>,
    /// The last accepted TOTP time step (replay guard). `None` when nothing has
    /// been accepted yet.
    pub last_step: Option<i64>,
}

pub struct TotpRepository;

impl TotpRepository {
    /// The account's TOTP row, or `None` when the account has none.
    pub async fn get(db: &ServerDb, account_id: &str) -> Result<Option<TotpRow>, sqlx::Error> {
        let row = db
            .query(
                "SELECT issuer, account_name, algorithm, digits, period, secret_ciphertext, \
                 enabled_at, last_step \
                 FROM account_two_factor WHERE account_id = ?",
            )
            .bind(account_id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| TotpRow {
            issuer: row.get("issuer"),
            account_name: row.get("account_name"),
            algorithm: row.get("algorithm"),
            digits: row.get::<i64, _>("digits") as u8,
            period: row.get::<i64, _>("period") as u32,
            secret_ciphertext: row.get("secret_ciphertext"),
            enabled_at: row.get("enabled_at"),
            last_step: row.get("last_step"),
        }))
    }

    /// Replaces the account's enrollment: a fresh pending secret with no
    /// `enabled_at`. Insert-or-replace keyed on the account keeps the flow
    /// idempotent — re-enrolling retires the previous secret (enabled or
    /// pending) in one statement and clears its replay guard, exactly like
    /// re-generating recovery codes retires the old set. `Dialect::upsert_stmt`
    /// renders the per-engine syntax.
    pub async fn insert_pending(
        db: &ServerDb,
        account_id: &str,
        issuer: &str,
        account_name: &str,
        ciphertext: &[u8],
        now: &str,
    ) -> Result<(), sqlx::Error> {
        let sql = db.dialect().upsert_stmt(
            "account_two_factor",
            "account_id, issuer, account_name, secret_ciphertext, enabled_at, created_at, updated_at",
            "?, ?, ?, ?, NULL, ?, ?",
            "account_id",
            "issuer = excluded.issuer, \
             account_name = excluded.account_name, \
             secret_ciphertext = excluded.secret_ciphertext, \
             enabled_at = NULL, \
             last_step = NULL, \
             updated_at = excluded.updated_at",
        );
        db.query(&sql)
            .bind(account_id)
            .bind(issuer)
            .bind(account_name)
            .bind(ciphertext)
            .bind(now)
            .bind(now)
            .execute(db.pool())
            .await?;
        Ok(())
    }

    /// Confirms a pending enrollment. Returns `false` when there is nothing to
    /// confirm (already enabled, or never enrolled) — callers answer uniformly.
    pub async fn enable(db: &ServerDb, account_id: &str, now: &str) -> Result<bool, sqlx::Error> {
        let done = db
            .query(
                "UPDATE account_two_factor SET enabled_at = ?, updated_at = ? \
                 WHERE account_id = ? AND enabled_at IS NULL",
            )
            .bind(now)
            .bind(now)
            .bind(account_id)
            .execute(db.pool())
            .await?
            .rows_affected();
        Ok(done == 1)
    }

    /// Records the accepted time step, only when it advances the guard. The
    /// conditional `UPDATE` makes the compare-and-set atomic, so a replayed
    /// step (same window, or older) cannot refresh it.
    pub async fn accept_step(
        db: &ServerDb,
        account_id: &str,
        step: i64,
        now: &str,
    ) -> Result<bool, sqlx::Error> {
        let advanced = db
            .query(
                "UPDATE account_two_factor SET last_step = ?, updated_at = ? \
                 WHERE account_id = ? AND (last_step IS NULL OR last_step < ?)",
            )
            .bind(step)
            .bind(now)
            .bind(account_id)
            .bind(step)
            .execute(db.pool())
            .await?
            .rows_affected();
        Ok(advanced == 1)
    }

    /// Clears the account's second factor (a valid code is required before this
    /// is called by the handler). Fail-closed: `false` means the factor was
    /// already gone, which the caller treats as "not enabled".
    pub async fn delete(db: &ServerDb, account_id: &str) -> Result<bool, sqlx::Error> {
        let gone = db
            .query("DELETE FROM account_two_factor WHERE account_id = ?")
            .bind(account_id)
            .execute(db.pool())
            .await?
            .rows_affected();
        Ok(gone == 1)
    }
}

pub struct MfaTicketsRepository;

impl MfaTicketsRepository {
    /// Issues a ticket bound to `account_id`. The plaintext is never stored; the
    /// caller keeps it and hands it to the challenge request.
    pub async fn issue(
        db: &ServerDb,
        ticket_hash: &str,
        account_id: &str,
        expires_at: &str,
    ) -> Result<(), sqlx::Error> {
        db.query(
            "INSERT INTO mfa_tickets (ticket_hash, account_id, expires_at) \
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
    /// caller can set `consumed_at`, so two simultaneous challenges with the
    /// same ticket cannot both be admitted — the loser sees 0 affected rows.
    pub async fn redeem(
        db: &ServerDb,
        ticket_hash: &str,
        now: &str,
    ) -> Result<Option<String>, sqlx::Error> {
        let mut tx = db.begin().await?;
        let claimed = db
            .query(
                "UPDATE mfa_tickets SET consumed_at = ? \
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
            .query_scalar("SELECT account_id FROM mfa_tickets WHERE ticket_hash = ?")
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
            .query("DELETE FROM mfa_tickets WHERE expires_at < ?")
            .bind(older_than)
            .execute(db.pool())
            .await?;
        Ok(done.rows_affected())
    }
}
