//! MT-COLLAB-002 (DR-8) Emergency Access repository: the `emergency_access`
//! state machine + the escrowed `key_envelope`.
//!
//! Zero-knowledge boundary: the server stores the trustee-sealed envelope
//! ciphertext and never the grantor's key material or plaintext. Every
//! transition below is a single conditional `UPDATE`/`DELETE` scoped by the
//! acting account id and the *expected current state*, so an out-of-order or
//! repeated transition affects 0 rows and can never double-apply (the wait-gate
//! release in particular is one atomic statement, so two concurrent releases
//! cannot both hand the envelope back).

use sqlx::Row;

use crate::db::ServerDb;

/// One row of `emergency_access` as the server sees it.
#[derive(Debug, Clone)]
pub struct EmergencyAccessRow {
    pub id: String,
    pub grantor_id: String,
    pub trustee_id: String,
    pub mode: String,
    pub status: String,
    pub wait_time_days: i64,
    pub trustee_key_fingerprint: Option<String>,
    pub key_envelope: Option<Vec<u8>>,
    pub invited_at: String,
    pub accepted_at: Option<String>,
    pub confirmed_at: Option<String>,
    pub initiated_at: Option<String>,
    pub approved_at: Option<String>,
    pub rejected_at: Option<String>,
    pub released_at: Option<String>,
    pub updated_at: String,
}

/// The fields an invitation writes (everything else starts at its default).
pub struct EmergencyAccessWrite<'a> {
    pub id: &'a str,
    pub grantor_id: &'a str,
    pub trustee_id: &'a str,
    pub mode: &'a str,
    pub wait_time_days: i64,
    pub trustee_key_fingerprint: Option<&'a str>,
    pub invited_at: &'a str,
}

const COLUMNS: &str = "id, grantor_id, trustee_id, mode, status, wait_time_days, \
                       trustee_key_fingerprint, key_envelope, invited_at, accepted_at, \
                       confirmed_at, initiated_at, approved_at, rejected_at, released_at, \
                       updated_at";

fn row_to_row(row: &sqlx::any::AnyRow) -> EmergencyAccessRow {
    EmergencyAccessRow {
        id: row.get("id"),
        grantor_id: row.get("grantor_id"),
        trustee_id: row.get("trustee_id"),
        mode: row.get("mode"),
        status: row.get("status"),
        wait_time_days: row.get("wait_time_days"),
        trustee_key_fingerprint: row.get("trustee_key_fingerprint"),
        key_envelope: row.get("key_envelope"),
        invited_at: row.get("invited_at"),
        accepted_at: row.get("accepted_at"),
        confirmed_at: row.get("confirmed_at"),
        initiated_at: row.get("initiated_at"),
        approved_at: row.get("approved_at"),
        rejected_at: row.get("rejected_at"),
        released_at: row.get("released_at"),
        updated_at: row.get("updated_at"),
    }
}

pub struct EmergencyAccessRepository;

impl EmergencyAccessRepository {
    pub async fn insert(
        db: &ServerDb,
        write: &EmergencyAccessWrite<'_>,
    ) -> Result<(), sqlx::Error> {
        db.query(
            "INSERT INTO emergency_access \
             (id, grantor_id, trustee_id, mode, status, wait_time_days, \
              trustee_key_fingerprint, invited_at, updated_at) \
             VALUES (?, ?, ?, ?, 'invited', ?, ?, ?, ?)",
        )
        .bind(write.id)
        .bind(write.grantor_id)
        .bind(write.trustee_id)
        .bind(write.mode)
        .bind(write.wait_time_days)
        .bind(write.trustee_key_fingerprint)
        .bind(write.invited_at)
        .bind(write.invited_at)
        .execute(db.pool())
        .await?;
        Ok(())
    }

    pub async fn fetch_by_id(
        db: &ServerDb,
        id: &str,
    ) -> Result<Option<EmergencyAccessRow>, sqlx::Error> {
        let row = db
            .query(&format!(
                "SELECT {COLUMNS} FROM emergency_access WHERE id = ?"
            ))
            .bind(id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.as_ref().map(row_to_row))
    }

    /// The caller's arrangements (as grantor or trustee), newest first.
    pub async fn list_for_account(
        db: &ServerDb,
        account_id: &str,
    ) -> Result<Vec<EmergencyAccessRow>, sqlx::Error> {
        let rows = db
            .query(&format!(
                "SELECT {COLUMNS} FROM emergency_access \
                 WHERE grantor_id = ? OR trustee_id = ? \
                 ORDER BY invited_at DESC, id DESC"
            ))
            .bind(account_id)
            .bind(account_id)
            .fetch_all(db.pool())
            .await?;
        Ok(rows.iter().map(row_to_row).collect())
    }

    /// Number of non-rejected arrangements for a grantor/trustee pair (the
    /// duplicate-invitation guard).
    pub async fn active_pair_count(
        db: &ServerDb,
        grantor_id: &str,
        trustee_id: &str,
    ) -> Result<i64, sqlx::Error> {
        db.query_scalar(
            "SELECT COUNT(*) FROM emergency_access \
             WHERE grantor_id = ? AND trustee_id = ? AND status != 'rejected'",
        )
        .bind(grantor_id)
        .bind(trustee_id)
        .fetch_one(db.pool())
        .await
    }

    /// invited → accepted (trustee only).
    pub async fn accept(
        db: &ServerDb,
        id: &str,
        trustee_id: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE emergency_access SET status = 'accepted', accepted_at = ?, updated_at = ? \
                 WHERE id = ? AND trustee_id = ? AND status = 'invited'",
            )
            .bind(now)
            .bind(now)
            .bind(id)
            .bind(trustee_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// accepted → confirmed with the escrowed envelope (grantor only). The
    /// conditional state guard makes a double-confirm a no-op.
    #[allow(clippy::too_many_arguments)]
    pub async fn confirm(
        db: &ServerDb,
        id: &str,
        grantor_id: &str,
        key_envelope: &[u8],
        trustee_key_fingerprint: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE emergency_access SET status = 'confirmed', confirmed_at = ?, \
                 key_envelope = ?, trustee_key_fingerprint = ?, updated_at = ? \
                 WHERE id = ? AND grantor_id = ? AND status = 'accepted'",
            )
            .bind(now)
            .bind(key_envelope)
            .bind(trustee_key_fingerprint)
            .bind(now)
            .bind(id)
            .bind(grantor_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// confirmed → initiated (trustee only). A repeated initiate affects 0
    /// rows, so the Herald alert cannot be fanned out twice.
    pub async fn initiate(
        db: &ServerDb,
        id: &str,
        trustee_id: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE emergency_access SET status = 'initiated', initiated_at = ?, updated_at = ? \
                 WHERE id = ? AND trustee_id = ? AND status = 'confirmed'",
            )
            .bind(now)
            .bind(now)
            .bind(id)
            .bind(trustee_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// initiated → recovery_approved by explicit grantor approval (bypasses the
    /// wait window by consent). The released envelope is handed over separately
    /// by [`Self::release`].
    pub async fn approve(
        db: &ServerDb,
        id: &str,
        grantor_id: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE emergency_access SET status = 'recovery_approved', approved_at = ?, \
                 updated_at = ? \
                 WHERE id = ? AND grantor_id = ? AND status = 'initiated' AND released_at IS NULL",
            )
            .bind(now)
            .bind(now)
            .bind(id)
            .bind(grantor_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// Reject/revoke a live arrangement (grantor only): terminal `rejected`,
    /// and the escrowed envelope is destroyed in the same statement so it can
    /// never be released afterwards.
    pub async fn reject(
        db: &ServerDb,
        id: &str,
        grantor_id: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE emergency_access SET status = 'rejected', rejected_at = ?, \
                 key_envelope = NULL, updated_at = ? \
                 WHERE id = ? AND grantor_id = ? AND released_at IS NULL \
                   AND status IN ('invited', 'accepted', 'confirmed', 'initiated', 'recovery_approved')",
            )
            .bind(now)
            .bind(now)
            .bind(id)
            .bind(grantor_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// The single atomic wait-gate release (trustee only): advances
    /// `initiated`/`recovery_approved` to `recovery_approved` and stamps
    /// `released_at`, but only while `released_at IS NULL` and either the
    /// grantor already approved or the wait window has elapsed
    /// (`initiated_at <= threshold`, computed server-side from the server
    /// clock). `rows_affected == 1` is the one and only release.
    pub async fn release(
        db: &ServerDb,
        id: &str,
        trustee_id: &str,
        threshold: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE emergency_access SET status = 'recovery_approved', \
                 released_at = ?, updated_at = ? \
                 WHERE id = ? AND trustee_id = ? AND released_at IS NULL \
                   AND status IN ('initiated', 'recovery_approved') \
                   AND (approved_at IS NOT NULL OR initiated_at <= ?)",
            )
            .bind(now)
            .bind(now)
            .bind(id)
            .bind(trustee_id)
            .bind(threshold)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// Cancel/dissolve an arrangement (grantor only): the row (and any escrowed
    /// envelope) disappears.
    pub async fn delete(db: &ServerDb, id: &str, grantor_id: &str) -> Result<u64, sqlx::Error> {
        let changed = db
            .query("DELETE FROM emergency_access WHERE id = ? AND grantor_id = ?")
            .bind(id)
            .bind(grantor_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }
}
