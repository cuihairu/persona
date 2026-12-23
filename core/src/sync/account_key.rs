//! MT-003: the account-level X25519 keypair (MULTI_TENANT_ORG_DESIGN DR-2) — the
//! sync/storage home of the account key item (item kind `account_key`). The type
//! lives beside the sync primitives (not the feature-gated `accounts` module)
//! because the materializer and the service layer consume it unconditionally.
//!
//! One keypair per account: the public key is hosted server-side
//! (`accounts.public_key`) and anchors the org two-step enrollment fingerprint
//! check; the private key never leaves the device in the clear — locally it
//! lives in the `account_keys` table as a master-key-wrapped envelope (the same
//! two-layer scheme as credentials), and it travels to the account's other
//! devices as a sync item (`ItemKind::AccountKey`, group-key sealed like every
//! other sync payload).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::encryption::EncryptionService;
use crate::storage::database::Database;
use crate::{PersonaError, Result};

/// Account identity keypair (X25519). Same construction discipline as the sync
/// device keypair: the secret only appears at generation and at explicit
/// `secret_bytes` reads, and is zeroized on drop.
pub struct AccountKeyPair {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl AccountKeyPair {
    /// Generate a fresh account keypair (registration / initialization time).
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        rand::RngExt::fill(&mut rand::rng(), &mut secret);
        Self::from_secret(secret)
    }

    /// Restore from private key bytes; the public key is derived immediately.
    pub fn from_secret(secret: [u8; 32]) -> Self {
        use x25519_dalek::{PublicKey, StaticSecret};
        let public = PublicKey::from(&StaticSecret::from(secret));
        Self {
            secret: Zeroizing::new(secret),
            public: public.to_bytes(),
        }
    }

    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn public_bytes(&self) -> &[u8; 32] {
        &self.public
    }
}

/// The sync payload plaintext for an account key item: everything a peer device
/// needs to reconstruct the local `account_keys` row. Sealed with the item key
/// (`seal`/`open`), exactly like [`crate::sync::snapshot::SyncItemSnapshot`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountKeySnapshot {
    pub account_id: String,
    pub public_key: [u8; 32],
    pub private_key: [u8; 32],
}

impl AccountKeySnapshot {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(bincode::serialize(self)?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }

    /// Seal with the item key (the sync payload's `ciphertext` field).
    pub fn seal(&self, item_key: &[u8; 32]) -> Result<Vec<u8>> {
        EncryptionService::new(item_key)
            .encrypt(&self.to_bytes()?)
            .map_err(|e| {
                PersonaError::CryptographicError(format!("failed to seal account key: {e}")).into()
            })
    }

    /// Open (materialization path; a wrong key or tampered ciphertext is
    /// always fail-closed).
    pub fn open(sealed: &[u8], item_key: &[u8; 32]) -> Result<Self> {
        let bytes = EncryptionService::new(item_key)
            .decrypt(sealed)
            .map_err(|e| {
                PersonaError::CryptographicError(format!("failed to open account key: {e}"))
            })?;
        Self::from_bytes(&bytes)
    }
}

/// A stored account key row (the envelope form — private key never decrypted
/// until an explicit `open` with the master-key hierarchy).
#[derive(Debug, Clone)]
pub struct AccountKeyRow {
    pub account_id: String,
    pub item_id: String,
    pub public_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub wrapped_item_key: Vec<u8>,
}

pub struct AccountKeyRepository {
    db: Database,
}

impl AccountKeyRepository {
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Insert-or-replace by account_id (the account has exactly one keypair;
    /// a re-materialization of the same item refreshes the row idempotently).
    pub async fn upsert(&self, row: &AccountKeyRow) -> Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO account_keys
             (account_id, item_id, public_key, ciphertext, wrapped_item_key, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id) DO UPDATE SET
                item_id = excluded.item_id,
                public_key = excluded.public_key,
                ciphertext = excluded.ciphertext,
                wrapped_item_key = excluded.wrapped_item_key,
                updated_at = excluded.updated_at",
        )
        .bind(&row.account_id)
        .bind(&row.item_id)
        .bind(&row.public_key)
        .bind(&row.ciphertext)
        .bind(&row.wrapped_item_key)
        .bind(&now)
        .bind(&now)
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    pub async fn find_by_account(&self, account_id: &str) -> Result<Option<AccountKeyRow>> {
        let row = sqlx::query(
            "SELECT account_id, item_id, public_key, ciphertext, wrapped_item_key
             FROM account_keys WHERE account_id = ?",
        )
        .bind(account_id)
        .fetch_optional(self.db.pool())
        .await?;
        Ok(row.map(|r| Self::map(&r)))
    }

    pub async fn delete_by_item_id(&self, item_id: &str) -> Result<()> {
        sqlx::query("DELETE FROM account_keys WHERE item_id = ?")
            .bind(item_id)
            .execute(self.db.pool())
            .await?;
        Ok(())
    }

    fn map(row: &sqlx::sqlite::SqliteRow) -> AccountKeyRow {
        use sqlx::Row;
        AccountKeyRow {
            account_id: row.get("account_id"),
            item_id: row.get("item_id"),
            public_key: row.get("public_key"),
            ciphertext: row.get("ciphertext"),
            wrapped_item_key: row.get("wrapped_item_key"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_roundtrip_and_public_derivation() {
        let pair = AccountKeyPair::generate();
        let restored = AccountKeyPair::from_secret(*pair.secret_bytes());
        assert_eq!(pair.public_bytes(), restored.public_bytes());
        assert_ne!(pair.public_bytes(), pair.secret_bytes());
    }

    #[test]
    fn snapshot_seal_open_roundtrip() {
        let pair = AccountKeyPair::generate();
        let snapshot = AccountKeySnapshot {
            account_id: "acct-1".to_string(),
            public_key: *pair.public_bytes(),
            private_key: *pair.secret_bytes(),
        };
        let item_key = EncryptionService::generate_key();
        let sealed = snapshot.seal(&item_key).unwrap();
        let opened = AccountKeySnapshot::open(&sealed, &item_key).unwrap();
        assert_eq!(opened.account_id, "acct-1");
        assert_eq!(&opened.public_key, pair.public_bytes());
        assert_eq!(&opened.private_key, pair.secret_bytes());

        // A wrong item key fails closed.
        let other = EncryptionService::generate_key();
        assert!(AccountKeySnapshot::open(&sealed, &other).is_err());
    }
}
