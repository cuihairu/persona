//! MT-RT-001e (DR-10) repositories for the generic non-TOTP second-factor
//! state table (migration 0027, all three dialects).
//!
//! `account_second_factor` backs the two external-validator factors — YubiKey
//! OTP (`kind = 'yubikey'`) and Duo Security (`kind = 'duo'`). One row per
//! `(account_id, kind)`; `enabled_at IS NULL` means enrolled-but-unconfirmed
//! (both current factors enable at enrollment, so the column exists for the
//! shared shape). What the table deliberately never holds: the full YubiKey
//! OTP (only the 12-character public ID is stored) and any API secret key.
//!
//! One-factor-per-account is **not** a schema constraint here — the mutual
//! exclusion lives in the enrollment handlers (a 409 when any factor is
//! already live), exactly like the TOTP/email pair before it.
//!
//! Zero-knowledge boundary: account-authentication metadata only. No vault
//! content, no key envelope, no material the client would not already have
//! presented.

use sqlx::Row;

use crate::db::ServerDb;

/// The `kind` strings the API layer and this repository agree on.
pub const KIND_YUBIKEY: &str = "yubikey";
pub const KIND_DUO: &str = "duo";

/// A stored `account_second_factor` row.
#[derive(Debug, Clone)]
pub struct SecondFactorRow {
    pub factor_id: String,
    pub enabled_at: Option<String>,
}

pub struct SecondFactorRepository;

impl SecondFactorRepository {
    /// The account's row for one factor kind, or `None` when it never enrolled.
    pub async fn get(
        db: &ServerDb,
        account_id: &str,
        kind: &str,
    ) -> Result<Option<SecondFactorRow>, sqlx::Error> {
        let row = db
            .query(
                "SELECT factor_id, enabled_at FROM account_second_factor \
                 WHERE account_id = ? AND kind = ?",
            )
            .bind(account_id)
            .bind(kind)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| SecondFactorRow {
            factor_id: row.get("factor_id"),
            enabled_at: row.get("enabled_at"),
        }))
    }

    /// The kinds the account currently has **live** (`enabled_at` set). The
    /// login path fails closed on more than one (operator damage), so this
    /// listing must be exact.
    pub async fn enabled_kinds(
        db: &ServerDb,
        account_id: &str,
    ) -> Result<Vec<String>, sqlx::Error> {
        let rows = db
            .query(
                "SELECT kind FROM account_second_factor \
                 WHERE account_id = ? AND enabled_at IS NOT NULL",
            )
            .bind(account_id)
            .fetch_all(db.pool())
            .await?;
        Ok(rows.iter().map(|row| row.get("kind")).collect())
    }

    /// Inserts or replaces the account's row for `kind`, enabling it in the
    /// same statement. Re-enrolling retires the previous factor id (one row
    /// per kind by primary key), exactly like TOTP's insert-or-replace
    /// enrollment. The handler has already refused an already-live factor, so
    /// reaching here with an enabled row means a re-enrollment the caller
    /// deliberately allowed.
    pub async fn replace_enabled(
        db: &ServerDb,
        account_id: &str,
        kind: &str,
        factor_id: &str,
        now: &str,
    ) -> Result<(), sqlx::Error> {
        let sql = db.dialect().upsert_stmt(
            "account_second_factor",
            "account_id, kind, factor_id, enabled_at, created_at, updated_at",
            "?, ?, ?, ?, ?, ?",
            "account_id, kind",
            "factor_id = excluded.factor_id, \
             enabled_at = excluded.enabled_at, \
             updated_at = excluded.updated_at",
        );
        db.query(&sql)
            .bind(account_id)
            .bind(kind)
            .bind(factor_id)
            .bind(now)
            .bind(now)
            .bind(now)
            .execute(db.pool())
            .await?;
        Ok(())
    }

    /// Drops the account's row for `kind`. `false` means it was already gone.
    pub async fn delete(db: &ServerDb, account_id: &str, kind: &str) -> Result<bool, sqlx::Error> {
        let gone = db
            .query("DELETE FROM account_second_factor WHERE account_id = ? AND kind = ?")
            .bind(account_id)
            .bind(kind)
            .execute(db.pool())
            .await?
            .rows_affected();
        Ok(gone == 1)
    }
}
