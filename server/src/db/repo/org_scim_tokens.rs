//! MT-IAM-001a `org_scim_tokens` repository: org-scoped SCIM provisioning
//! credentials (one SHA-256-hashed bearer token per row).
//!
//! Zero-knowledge / credential hygiene boundary: this repository never sees the
//! plaintext token — it is handed the base64url SHA-256 digest at create/rotate
//! time and only ever looks rows up by that digest. The plaintext is returned
//! to the caller exactly once by the API layer and is never stored, logged, or
//! included in audit payloads. A revoked token stays revoked; there is no
//! un-revoke (create a new token instead).

use sqlx::Row;

use crate::db::ServerDb;

/// One row of `org_scim_tokens` as the server sees it (hash only, never the token).
#[derive(Debug, Clone)]
pub struct OrgScimTokenRow {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub token_hash: String,
    pub created_by: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

fn row_to_token(row: &sqlx::any::AnyRow) -> OrgScimTokenRow {
    OrgScimTokenRow {
        id: row.get("id"),
        org_id: row.get("org_id"),
        name: row.get("name"),
        token_hash: row.get("token_hash"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
        revoked_at: row.get("revoked_at"),
    }
}

const COLUMNS: &str =
    "id, org_id, name, token_hash, created_by, created_at, last_used_at, revoked_at";

pub struct OrgScimTokensRepository;

impl OrgScimTokensRepository {
    /// The fields a token create/rotate touches (the digest is already computed
    /// by the caller).
    pub async fn insert(
        db: &ServerDb,
        id: &str,
        org_id: &str,
        name: &str,
        token_hash: &str,
        created_by: &str,
    ) -> Result<(), sqlx::Error> {
        db.query(
            "INSERT INTO org_scim_tokens (id, org_id, name, token_hash, created_by) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(org_id)
        .bind(name)
        .bind(token_hash)
        .bind(created_by)
        .execute(db.pool())
        .await?;
        Ok(())
    }

    /// Authentication lookup: by the digest of the presented bearer token. The
    /// digest is the lookup key itself (high-entropy secret, like the
    /// notification ticket), so no separate verifier compare is needed — an
    /// unknown token simply misses the row.
    pub async fn fetch_by_token_hash(
        db: &ServerDb,
        token_hash: &str,
    ) -> Result<Option<OrgScimTokenRow>, sqlx::Error> {
        let row = db
            .query(&format!(
                "SELECT {COLUMNS} FROM org_scim_tokens WHERE token_hash = ?"
            ))
            .bind(token_hash)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| row_to_token(&row)))
    }

    /// The org-scoped management lookup (cross-org ids are invisible).
    pub async fn fetch_by_id(
        db: &ServerDb,
        org_id: &str,
        id: &str,
    ) -> Result<Option<OrgScimTokenRow>, sqlx::Error> {
        let row = db
            .query(&format!(
                "SELECT {COLUMNS} FROM org_scim_tokens WHERE id = ? AND org_id = ?"
            ))
            .bind(id)
            .bind(org_id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| row_to_token(&row)))
    }

    /// Metadata listing for an org (the digest rides along but must never be
    /// serialized — the API layer projects it away).
    pub async fn list_for_org(
        db: &ServerDb,
        org_id: &str,
    ) -> Result<Vec<OrgScimTokenRow>, sqlx::Error> {
        let rows = db
            .query(&format!(
                "SELECT {COLUMNS} FROM org_scim_tokens WHERE org_id = ? ORDER BY created_at, id"
            ))
            .bind(org_id)
            .fetch_all(db.pool())
            .await?;
        Ok(rows.iter().map(row_to_token).collect())
    }

    /// Rotation: replaces the stored digest (the old token dies here).
    pub async fn set_token_hash(
        db: &ServerDb,
        org_id: &str,
        id: &str,
        token_hash: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query("UPDATE org_scim_tokens SET token_hash = ? WHERE id = ? AND org_id = ?")
            .bind(token_hash)
            .bind(id)
            .bind(org_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// Revocation is one-way (a revoked token stays revoked; create a new token
    /// instead of un-revoking). Idempotent.
    pub async fn set_revoked(
        db: &ServerDb,
        org_id: &str,
        id: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE org_scim_tokens SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(id)
            .bind(org_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// A successful SCIM call stamps the token (best-effort signal for
    /// operators; a failure does not block the request path in the caller).
    pub async fn touch_last_used(db: &ServerDb, id: &str, now: &str) -> Result<(), sqlx::Error> {
        db.query("UPDATE org_scim_tokens SET last_used_at = ? WHERE id = ?")
            .bind(now)
            .bind(id)
            .execute(db.pool())
            .await?;
        Ok(())
    }
}
