//! MT-RT-001f (DR-11) `org_api_keys` repository: org-level machine credentials
//! (`client_id` + Argon2id-hashed `client_secret`) for external automation.
//!
//! Zero-knowledge / credential hygiene boundary: this repository never sees the
//! plaintext `client_secret` — it is handed the Argon2id PHC at create/rotate
//! time and only ever reads the hash back for verification. The plaintext is
//! returned to the caller exactly once by the API layer and never stored,
//! logged, or included in audit payloads.

use sqlx::Row;

use crate::db::ServerDb;

/// One row of `org_api_keys` as the server sees it (hash only, never the secret).
#[derive(Debug, Clone)]
pub struct OrgApiKeyRow {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub client_id: String,
    pub secret_hash: String,
    /// Comma-separated allow-list (e.g. `members.read,collections.write`).
    pub scopes: String,
    pub created_by: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub expires_at: Option<String>,
}

impl OrgApiKeyRow {
    /// The parsed scope allow-list.
    pub fn scope_list(&self) -> Vec<String> {
        self.scopes
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

fn row_to_key(row: &sqlx::any::AnyRow) -> OrgApiKeyRow {
    OrgApiKeyRow {
        id: row.get("id"),
        org_id: row.get("org_id"),
        name: row.get("name"),
        client_id: row.get("client_id"),
        secret_hash: row.get("secret_hash"),
        scopes: row.get("scopes"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
        revoked_at: row.get("revoked_at"),
        expires_at: row.get("expires_at"),
    }
}

const COLUMNS: &str = "id, org_id, name, client_id, secret_hash, scopes, created_by, \
                       created_at, last_used_at, revoked_at, expires_at";

/// The fields a key create touches (the secret is already hashed by the caller).
pub struct OrgApiKeyWrite<'a> {
    pub id: &'a str,
    pub org_id: &'a str,
    pub name: &'a str,
    pub client_id: &'a str,
    pub secret_hash: &'a str,
    pub scopes: &'a str,
    pub created_by: &'a str,
    pub expires_at: Option<&'a str>,
}

pub struct OrgApiKeysRepository;

impl OrgApiKeysRepository {
    pub async fn insert(db: &ServerDb, key: &OrgApiKeyWrite<'_>) -> Result<(), sqlx::Error> {
        db.query(
            "INSERT INTO org_api_keys \
             (id, org_id, name, client_id, secret_hash, scopes, created_by, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(key.id)
        .bind(key.org_id)
        .bind(key.name)
        .bind(key.client_id)
        .bind(key.secret_hash)
        .bind(key.scopes)
        .bind(key.created_by)
        .bind(key.expires_at)
        .execute(db.pool())
        .await?;
        Ok(())
    }

    /// Machine-authentication lookup: by the public `client_id` only (the
    /// secret is verified against the returned hash by the caller).
    pub async fn fetch_by_client_id(
        db: &ServerDb,
        client_id: &str,
    ) -> Result<Option<OrgApiKeyRow>, sqlx::Error> {
        let row = db
            .query(&format!(
                "SELECT {COLUMNS} FROM org_api_keys WHERE client_id = ?"
            ))
            .bind(client_id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| row_to_key(&row)))
    }

    /// The org-scoped management lookup (cross-org ids are invisible).
    pub async fn fetch_by_id(
        db: &ServerDb,
        org_id: &str,
        id: &str,
    ) -> Result<Option<OrgApiKeyRow>, sqlx::Error> {
        let row = db
            .query(&format!(
                "SELECT {COLUMNS} FROM org_api_keys WHERE id = ? AND org_id = ?"
            ))
            .bind(id)
            .bind(org_id)
            .fetch_optional(db.pool())
            .await?;
        Ok(row.map(|row| row_to_key(&row)))
    }

    /// Metadata listing for an org (the hash rides along but must never be
    /// serialized — the API layer projects it away).
    pub async fn list_for_org(
        db: &ServerDb,
        org_id: &str,
    ) -> Result<Vec<OrgApiKeyRow>, sqlx::Error> {
        let rows = db
            .query(&format!(
                "SELECT {COLUMNS} FROM org_api_keys WHERE org_id = ? ORDER BY created_at, id"
            ))
            .bind(org_id)
            .fetch_all(db.pool())
            .await?;
        Ok(rows.iter().map(row_to_key).collect())
    }

    /// Rotation: replaces the stored hash (the old secret dies here).
    pub async fn set_secret_hash(
        db: &ServerDb,
        org_id: &str,
        id: &str,
        secret_hash: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query("UPDATE org_api_keys SET secret_hash = ? WHERE id = ? AND org_id = ?")
            .bind(secret_hash)
            .bind(id)
            .bind(org_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// Revocation is one-way (a revoked key stays revoked; create a new key
    /// instead of un-revoking).
    pub async fn set_revoked(
        db: &ServerDb,
        org_id: &str,
        id: &str,
        now: &str,
    ) -> Result<u64, sqlx::Error> {
        let changed = db
            .query(
                "UPDATE org_api_keys SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(id)
            .bind(org_id)
            .execute(db.pool())
            .await?;
        Ok(changed.rows_affected())
    }

    /// Successful machine authentication stamps the key (best-effort signal
    /// for operators; a failure does not block the request path in the caller).
    pub async fn touch_last_used(db: &ServerDb, id: &str, now: &str) -> Result<(), sqlx::Error> {
        db.query("UPDATE org_api_keys SET last_used_at = ? WHERE id = ?")
            .bind(now)
            .bind(id)
            .execute(db.pool())
            .await?;
        Ok(())
    }
}
