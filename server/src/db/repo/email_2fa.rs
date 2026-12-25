//! MT-RT-001d (DR-10) server-side email-code 2FA repositories.
//!
//! Two tables back this surface (migration 0026, all three dialects):
//!
//! - `account_email_2fa` — one row per account whose second factor is an email
//!   code. `enabled_at IS NULL` means enrolled-but-unverified. Unlike
//!   `account_two_factor` there is no secret to encrypt: the server never needs
//!   to recover a code, only to compare a presented one.
//! - `account_email_otp` — the codes themselves: one row per sent code, holding
//!   the **Argon2id PHC hash** (the PHC string carries its own per-row random
//!   salt, so no separate salt column and no parameter ambiguity), a 5-minute
//!   expiry, a hard attempt counter and a one-shot `consumed_at`. A 6-digit
//!   code is a 10^6 space, so the real online defense is the attempt cap plus
//!   the expiry; Argon2id (the same hasher recovery codes use) additionally
//!   makes an offline brute force over a leaked table cost real work. The
//!   plaintext is only ever in the outbound mail body.
//!
//! Zero-knowledge boundary: both tables hold account-authentication metadata
//! only. They carry no vault content, no key envelope and no material the
//! client would not already have presented.

use sqlx::Row;

use crate::db::ServerDb;

/// How many wrong codes may be tried before a code is burned outright.
///
/// The cap is the primary defense for a 6-digit space: once `attempts` reaches
/// it the conditional `UPDATE`s stop matching, so the correct code is refused
/// too and a new code must be requested (a fresh SRP login re-mails one).
pub const MAX_EMAIL_OTP_ATTEMPTS: i64 = 5;

/// A stored `account_email_2fa` row. `enabled_at` is `None` while the mailed
/// enrollment code is still outstanding.
#[derive(Debug, Clone)]
pub struct EmailTwoFactorRow {
    pub enabled_at: Option<String>,
}

pub struct EmailOtpRepository;

impl EmailOtpRepository {
    /// The account's email-2FA state row, or `None` when it never enrolled.
    pub async fn get(
        db: &ServerDb,
        account_id: &str,
    ) -> Result<Option<EmailTwoFactorRow>, sqlx::Error> {
        let row = db
            .query("SELECT enabled_at FROM account_email_2fa WHERE account_id = ?")
            .bind(account_id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| EmailTwoFactorRow {
            enabled_at: row.get("enabled_at"),
        }))
    }

    /// Marks the enrollment pending (insert-if-absent). The handler has already
    /// refused an already-enabled factor, so an existing row here is a previous
    /// pending enrollment whose code this call supersedes.
    pub async fn begin_enrollment(
        db: &ServerDb,
        account_id: &str,
        now: &str,
    ) -> Result<(), sqlx::Error> {
        let sql = db.dialect().insert_ignore_stmt(
            "account_email_2fa",
            "account_id, enabled_at, created_at, updated_at",
            "?, NULL, ?, ?",
        );
        db.query(&sql)
            .bind(account_id)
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
                "UPDATE account_email_2fa SET enabled_at = ?, updated_at = ? \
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

    /// Stores a freshly minted code, invalidating (burning) any previous live
    /// code for the account in the same transaction: at most one code is
    /// redeemable at a time, so a leaked older mail cannot be stacked with a
    /// newer one.
    pub async fn insert_code(
        db: &ServerDb,
        id: &str,
        account_id: &str,
        code_hash: &str,
        expires_at: &str,
        now: &str,
    ) -> Result<(), sqlx::Error> {
        let mut tx = db.begin().await?;
        db.query(
            "UPDATE account_email_otp SET consumed_at = ? \
             WHERE account_id = ? AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
        db.query(
            "INSERT INTO account_email_otp \
             (id, account_id, code_hash, expires_at, attempts, consumed_at, created_at) \
             VALUES (?, ?, ?, ?, 0, NULL, ?)",
        )
        .bind(id)
        .bind(account_id)
        .bind(code_hash)
        .bind(expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Burns every live code of the account (used when the mail cannot even be
    /// dispatched: a code nobody received must not stay redeemable).
    pub async fn burn_live_codes(
        db: &ServerDb,
        account_id: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let done = db
            .query(
                "UPDATE account_email_otp SET consumed_at = ? \
                 WHERE account_id = ? AND consumed_at IS NULL",
            )
            .bind(now)
            .bind(account_id)
            .execute(db.pool())
            .await?
            .rows_affected();
        Ok(done)
    }

    /// The account's single redeemable code `(id, code_hash)`: unconsumed,
    /// unexpired, and below the attempt cap. `None` once the code is used,
    /// expired or burned.
    pub async fn live_code(
        db: &ServerDb,
        account_id: &str,
        now: &str,
        max_attempts: i64,
    ) -> Result<Option<(String, String)>, sqlx::Error> {
        db.query_as::<(String, String)>(
            "SELECT id, code_hash FROM account_email_otp \
             WHERE account_id = ? AND consumed_at IS NULL AND expires_at > ? AND attempts < ? \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(account_id)
        .bind(now)
        .bind(max_attempts)
        .fetch_optional(db.pool())
        .await
    }

    /// Records one failed verification. The `consumed_at IS NULL` guard keeps a
    /// spent code's counter frozen.
    pub async fn record_attempt(db: &ServerDb, id: &str) -> Result<u64, sqlx::Error> {
        let done = db
            .query(
                "UPDATE account_email_otp SET attempts = attempts + 1 \
                 WHERE id = ? AND consumed_at IS NULL",
            )
            .bind(id)
            .execute(db.pool())
            .await?
            .rows_affected();
        Ok(done)
    }

    /// One-shot consumption of a verified code.
    ///
    /// The conditional `UPDATE` is the single-use gate: at most one concurrent
    /// caller can set `consumed_at`, so two simultaneous challenges (or a
    /// replay) cannot both pass — the loser sees 0 affected rows. The attempt
    /// cap and the expiry are re-checked here, so a code that crossed either
    /// boundary between the read and the write is refused too.
    pub async fn consume(
        db: &ServerDb,
        id: &str,
        now: &str,
        max_attempts: i64,
    ) -> Result<bool, sqlx::Error> {
        let done = db
            .query(
                "UPDATE account_email_otp SET consumed_at = ? \
                 WHERE id = ? AND consumed_at IS NULL AND attempts < ? AND expires_at > ?",
            )
            .bind(now)
            .bind(id)
            .bind(max_attempts)
            .bind(now)
            .execute(db.pool())
            .await?
            .rows_affected();
        Ok(done == 1)
    }
}
