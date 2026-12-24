//! MT-COLLAB-001 (DR-7) Send repositories: the `sends` table plus the anonymous
//! access throttle ledger (`send_access_throttle`).
//!
//! Zero-knowledge boundary: these repositories never touch the client's
//! `send_key` (it lives only in the link's `#fragment`) and never touch
//! plaintext — `ciphertext` / file blobs are opaque to the server.

use sqlx::Row;

use crate::db::ServerDb;

/// One row of `sends` as the server sees it (ciphertext only).
#[derive(Debug, Clone)]
pub struct SendRow {
    pub id: String,
    pub account_id: String,
    pub send_type: String,
    pub ciphertext: Option<String>,
    pub file_name: Option<String>,
    pub file_path: Option<String>,
    pub size_bytes: i64,
    pub password_hash: Option<String>,
    pub max_access_count: i64,
    pub access_count: i64,
    pub expires_at: Option<String>,
    pub deletion_date: Option<String>,
    pub disabled: bool,
    pub created_at: String,
}

/// The fields a create touches (all optional except the ones the caller fills in).
#[allow(clippy::upper_case_acronyms)]
pub struct SendWrite<'a> {
    pub id: &'a str,
    pub account_id: &'a str,
    pub send_type: &'a str,
    pub ciphertext: Option<&'a str>,
    pub file_name: Option<&'a str>,
    pub file_path: Option<&'a str>,
    pub size_bytes: i64,
    pub password_hash: Option<&'a str>,
    pub max_access_count: i64,
    pub expires_at: Option<&'a str>,
    pub deletion_date: Option<&'a str>,
    pub created_at: &'a str,
}

const COLUMNS: &str = "id, account_id, type, ciphertext, file_name, file_path, size_bytes, \
                       password_hash, max_access_count, access_count, expires_at, \
                       deletion_date, disabled, created_at";

/// `disabled` is a boolean column on PostgreSQL but an integer on SQLite/MySQL —
/// read both shapes (the same convention the orgs code uses for `IS NOT NULL`).
fn any_bool(row: &sqlx::any::AnyRow, col: &str) -> bool {
    match row.try_get::<bool, _>(col) {
        Ok(v) => v,
        Err(_) => row.get::<i64, _>(col) != 0,
    }
}

fn row_to_send(row: &sqlx::any::AnyRow) -> SendRow {
    SendRow {
        id: row.get("id"),
        account_id: row.get("account_id"),
        send_type: row.get("type"),
        ciphertext: row.get("ciphertext"),
        file_name: row.get("file_name"),
        file_path: row.get("file_path"),
        size_bytes: row.get("size_bytes"),
        password_hash: row.get("password_hash"),
        max_access_count: row.get("max_access_count"),
        access_count: row.get("access_count"),
        expires_at: row.get("expires_at"),
        deletion_date: row.get("deletion_date"),
        disabled: any_bool(row, "disabled"),
        created_at: row.get("created_at"),
    }
}

pub struct SendsRepository;

impl SendsRepository {
    pub async fn insert(db: &ServerDb, send: &SendWrite<'_>) -> Result<(), sqlx::Error> {
        db.query(
            "INSERT INTO sends \
             (id, account_id, type, ciphertext, file_name, file_path, size_bytes, password_hash, \
              max_access_count, access_count, expires_at, deletion_date, disabled, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0, ?)",
        )
        .bind(send.id)
        .bind(send.account_id)
        .bind(send.send_type)
        .bind(send.ciphertext)
        .bind(send.file_name)
        .bind(send.file_path)
        .bind(send.size_bytes)
        .bind(send.password_hash)
        .bind(send.max_access_count)
        .bind(send.expires_at)
        .bind(send.deletion_date)
        .bind(send.created_at)
        .execute(db.pool())
        .await?;
        Ok(())
    }

    /// The anonymous path's row lookup: no account scoping (the whole point of
    /// the anonymous link), so the id must be unguessable.
    pub async fn fetch_by_id(db: &ServerDb, id: &str) -> Result<Option<SendRow>, sqlx::Error> {
        let row = db
            .query(&format!("SELECT {COLUMNS} FROM sends WHERE id = ?"))
            .bind(id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| row_to_send(&row)))
    }

    /// The owner-scoped lookup (cross-account ids are invisible).
    pub async fn fetch_owned(
        db: &ServerDb,
        id: &str,
        account_id: &str,
    ) -> Result<Option<SendRow>, sqlx::Error> {
        let row = db
            .query(&format!(
                "SELECT {COLUMNS} FROM sends WHERE id = ? AND account_id = ?"
            ))
            .bind(id)
            .bind(account_id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| row_to_send(&row)))
    }

    pub async fn list_for_account(
        db: &ServerDb,
        account_id: &str,
    ) -> Result<Vec<SendRow>, sqlx::Error> {
        let rows = db
            .query(&format!(
                "SELECT {COLUMNS} FROM sends WHERE account_id = ? \
                 ORDER BY created_at DESC, id DESC"
            ))
            .bind(account_id)
            .fetch_all(db.pool())
            .await?;
        Ok(rows.iter().map(row_to_send).collect())
    }

    /// Used bytes of the account's live Sends (the quota denominator).
    pub async fn used_bytes(db: &ServerDb, account_id: &str) -> Result<i64, sqlx::Error> {
        db.query_scalar("SELECT COALESCE(SUM(size_bytes), 0) FROM sends WHERE account_id = ?")
            .bind(account_id)
            .fetch_one(db.pool())
            .await
    }

    pub async fn update(
        db: &ServerDb,
        id: &str,
        account_id: &str,
        expires_at: Option<&str>,
        deletion_date: Option<&str>,
        max_access_count: Option<i64>,
        password_hash: Option<Option<&str>>,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE sends SET expires_at = COALESCE(?, expires_at), \
                 deletion_date = COALESCE(?, deletion_date), \
                 max_access_count = COALESCE(?, max_access_count), \
                 password_hash = COALESCE(?, password_hash) \
                 WHERE id = ? AND account_id = ?",
            )
            .bind(expires_at)
            .bind(deletion_date)
            .bind(max_access_count)
            .bind(password_hash)
            .bind(id)
            .bind(account_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    pub async fn set_disabled(
        db: &ServerDb,
        id: &str,
        account_id: &str,
        disabled: bool,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query("UPDATE sends SET disabled = ? WHERE id = ? AND account_id = ?")
            .bind(disabled)
            .bind(id)
            .bind(account_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// Deletes the row, returning `(rows_deleted, blob_path)` — the path to
    /// unlink when the Send was a file Send. `rows_deleted = 0` means the id
    /// was not owned by this account (or did not exist), and the caller must
    /// answer 404 rather than claim success.
    pub async fn delete(
        db: &ServerDb,
        id: &str,
        account_id: &str,
    ) -> Result<(u64, Option<String>), sqlx::Error> {
        let row = db
            .query("SELECT file_path FROM sends WHERE id = ? AND account_id = ?")
            .bind(id)
            .bind(account_id)
            .fetch_optional(db.pool())
            .await?;
        let Some(row) = row else {
            return Ok((0, None));
        };
        let file_path: Option<String> = row.get("file_path");
        let changed = db
            .query("DELETE FROM sends WHERE id = ? AND account_id = ?")
            .bind(id)
            .bind(account_id)
            .execute(db.pool())
            .await?;
        Ok((changed.rows_affected(), file_path))
    }

    /// Replaces the ciphertext body of a text Send (the owner re-encrypting
    /// under a new `send_key`).
    pub async fn set_ciphertext(
        db: &ServerDb,
        id: &str,
        account_id: &str,
        ciphertext: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query("UPDATE sends SET ciphertext = ? WHERE id = ? AND account_id = ?")
            .bind(ciphertext)
            .bind(id)
            .bind(account_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// Fail-closed gate + the access counter in one statement: the increment
    /// only happens while the Send is still deliverable, so an exhausted Send
    /// cannot be probed past its limit and a successful delivery always advances
    /// the counter. Returns `Some((access_count, max_access_count))` when the
    /// delivery went through, `None` when a gate refused it.
    pub async fn consume_access(
        db: &ServerDb,
        id: &str,
        expires_at: &str,
    ) -> Result<Option<(i64, i64)>, sqlx::Error> {
        let gate = "WHERE id = ? AND disabled = 0 \
                     AND (? IS NULL OR expires_at IS NULL OR expires_at > ?) \
                     AND (max_access_count = 0 OR access_count < max_access_count)";
        let count = if db.dialect().supports_delete_returning() {
            let row = db
                .query(&format!(
                    "UPDATE sends SET access_count = access_count + 1 {gate} \
                     RETURNING access_count, max_access_count"
                ))
                .bind(id)
                .bind(expires_at)
                .bind(expires_at)
                .fetch_optional(db.pool())
                .await?;
            row.map(|row| {
                (
                    row.get::<i64, _>("access_count"),
                    row.get::<i64, _>("max_access_count"),
                )
            })
        } else {
            // MySQL has no `UPDATE ... RETURNING`: the affected-row count is the
            // gate signal, then a scoped re-read reports the new counter.
            let changed = db
                .query(&format!(
                    "UPDATE sends SET access_count = access_count + 1 {gate}"
                ))
                .bind(id)
                .bind(expires_at)
                .bind(expires_at)
                .execute(db.pool())
                .await?;
            if changed.rows_affected() == 0 {
                return Ok(None);
            }
            let row = db
                .query("SELECT access_count, max_access_count FROM sends WHERE id = ?")
                .bind(id)
                .fetch_optional(db.pool())
                .await?;
            row.map(|row| {
                (
                    row.get::<i64, _>("access_count"),
                    row.get::<i64, _>("max_access_count"),
                )
            })
        };
        Ok(count)
    }

    /// The background cleanup: Sends past their `deletion_date` (falling back to
    /// `expires_at`), returning the file blobs that must be unlinked too.
    /// Idempotent — a second run finds nothing.
    pub async fn prune_due(
        db: &ServerDb,
        now: &str,
    ) -> Result<Vec<(String, Option<String>)>, sqlx::Error> {
        let due = "WHERE COALESCE(deletion_date, expires_at) IS NOT NULL \
                   AND COALESCE(deletion_date, expires_at) <= ?";
        if db.dialect().supports_delete_returning() {
            let rows = db
                .query(&format!("DELETE FROM sends {due} RETURNING id, file_path"))
                .bind(now)
                .fetch_all(db.pool())
                .await?;
            Ok(rows
                .into_iter()
                .map(|row| (row.get("id"), row.get::<Option<String>, _>("file_path")))
                .collect())
        } else {
            let rows = db
                .query(&format!("SELECT id, file_path FROM sends {due}"))
                .bind(now)
                .fetch_all(db.pool())
                .await?;
            let ids: Vec<String> = rows.iter().map(|row| row.get("id")).collect();
            if !ids.is_empty() {
                let placeholders = vec!["?"; ids.len()].join(", ");
                let mut query =
                    db.query(&format!("DELETE FROM sends WHERE id IN ({placeholders})"));
                for id in &ids {
                    query = query.bind(id);
                }
                query.execute(db.pool()).await?;
            }
            Ok(rows
                .iter()
                .map(|row| (row.get("id"), row.get::<Option<String>, _>("file_path")))
                .collect())
        }
    }

    /// Every live file blob (the orphan sweep's denominator).
    pub async fn live_file_paths(db: &ServerDb) -> Result<Vec<String>, sqlx::Error> {
        Ok(db
            .query_scalar::<Option<String>>(
                "SELECT file_path FROM sends WHERE type = 'file' AND file_path IS NOT NULL",
            )
            .fetch_all(db.pool())
            .await?
            .into_iter()
            .flatten()
            .collect())
    }

    /// Throttle ledger: is the peer inside a silence window?
    pub async fn in_silence(db: &ServerDb, peer_ip: &str, now: &str) -> Result<bool, sqlx::Error> {
        let until: Option<String> = db
            .query_scalar("SELECT silence_until FROM send_access_throttle WHERE peer_ip = ?")
            .bind(peer_ip)
            .fetch_optional(db.pool())
            .await?
            .flatten();
        Ok(until.is_some_and(|until| until.as_str() > now))
    }

    /// Records one refusal; reaching the consecutive-denial threshold arms a
    /// silence window and resets the counter (the window is the punishment, not a
    /// permanent ban — the same shape as the number-matching ledger).
    pub async fn record_denial(
        db: &ServerDb,
        peer_ip: &str,
        silence_secs: i64,
        max_denials: i64,
        now: &str,
    ) -> Result<(), sqlx::Error> {
        let denials: i64 = db
            .query_scalar::<i64>(
                "SELECT COALESCE(consecutive_denials, 0) FROM send_access_throttle \
                 WHERE peer_ip = ?",
            )
            .bind(peer_ip)
            .fetch_optional(db.pool())
            .await?
            .unwrap_or(0);
        let silence_until = if denials + 1 >= max_denials {
            let until = chrono::Utc::now() + chrono::Duration::seconds(silence_secs);
            Some(until.to_rfc3339())
        } else {
            None
        };
        // The streak is bound explicitly (a plain `?` assignment) so the bind list
        // stays at four placeholders on every engine; `excluded.updated_at` is
        // what `Dialect::upsert_stmt` rewrites to `VALUES(updated_at)` for MySQL.
        let sql = db.dialect().upsert_stmt(
            "send_access_throttle",
            "peer_ip, consecutive_denials, silence_until, updated_at",
            "?, ?, ?, ?",
            "peer_ip",
            "consecutive_denials = ?, silence_until = ?, updated_at = excluded.updated_at",
        );
        db.query(&sql)
            .bind(peer_ip)
            .bind(denials + 1)
            .bind(&silence_until)
            .bind(now)
            .execute(db.pool())
            .await?;
        Ok(())
    }

    /// A successful anonymous delivery clears the peer's streak.
    pub async fn clear_denials(db: &ServerDb, peer_ip: &str) -> Result<(), sqlx::Error> {
        db.query("UPDATE send_access_throttle SET consecutive_denials = 0 WHERE peer_ip = ?")
            .bind(peer_ip)
            .execute(db.pool())
            .await?;
        Ok(())
    }
}
