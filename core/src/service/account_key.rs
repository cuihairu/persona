//! MT-003: account-level X25519 keypair lifecycle on the service layer
//! (MULTI_TENANT_ORG_DESIGN DR-2).
//!
//! Flow: the host generates a [`AccountKeyPair`] before registration
//! (`generate_account_keypair`), uploads the public key with the registration
//! request (or the one-shot PUT), then persists the keypair locally
//! (`store_account_keypair`) — sealed with a fresh item key, wrapped by the
//! master key, and captured into the sync oplog so the account's other devices
//! materialize the same envelope (`ItemKind::AccountKey`).

use super::*;
use crate::crypto::key_hierarchy::KeyHierarchy;
use crate::sync::account_key::{
    AccountKeyPair, AccountKeyRepository, AccountKeyRow, AccountKeySnapshot,
};

impl PersonaService {
    /// Generate a fresh account keypair. Pure crypto — no state, callable before
    /// the account exists (the server assigns the account_id at registration).
    pub fn generate_account_keypair() -> AccountKeyPair {
        AccountKeyPair::generate()
    }

    /// Persist the account keypair locally (master-key-wrapped envelope) and
    /// hand it to the sync capture seam. Requires an unlocked session (the
    /// master encryption service guards this, fail-closed).
    pub async fn store_account_keypair(
        &self,
        account_id: &str,
        keypair: &AccountKeyPair,
    ) -> Result<()> {
        let master = self.get_master_encryption_service()?;
        let snapshot = AccountKeySnapshot {
            account_id: account_id.to_string(),
            public_key: *keypair.public_bytes(),
            private_key: *keypair.secret_bytes(),
        };
        // One item key seals the stored row and the sync payload alike (the
        // capture seam wraps the same key under the group key).
        let plain = snapshot.to_bytes()?;
        let (envelope, item_key) =
            KeyHierarchy::new(master).encrypt_with_new_item_key_revealed(&plain)?;
        let item_id = Uuid::new_v4();
        AccountKeyRepository::new(self.db.clone())
            .upsert(&AccountKeyRow {
                account_id: account_id.to_string(),
                item_id: item_id.to_string(),
                public_key: keypair.public_bytes().to_vec(),
                ciphertext: envelope.ciphertext.clone(),
                wrapped_item_key: envelope.wrapped_key,
            })
            .await?;
        self.capture_sync(
            item_id,
            ItemKind::AccountKey,
            OpType::Put,
            Some(envelope.ciphertext),
            Some(item_key),
        )
        .await;
        Ok(())
    }

    /// The account's public key, if initialized locally.
    pub async fn account_public_key(&self, account_id: &str) -> Result<Option<[u8; 32]>> {
        let row = AccountKeyRepository::new(self.db.clone())
            .find_by_account(account_id)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let public: [u8; 32] = row.public_key.try_into().map_err(|_| {
            PersonaError::CryptographicError("account_keys.public_key is not 32 bytes".to_string())
        })?;
        Ok(Some(public))
    }

    /// Open the account keypair (unwraps the item key with the master key, then
    /// opens the snapshot). Returns None when the account key was never
    /// initialized on this device; a wrong master key fails closed.
    pub async fn open_account_keypair(&self, account_id: &str) -> Result<Option<AccountKeyPair>> {
        let row = AccountKeyRepository::new(self.db.clone())
            .find_by_account(account_id)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let master = self.get_master_encryption_service()?;
        let plain = KeyHierarchy::new(master)
            .decrypt_with_wrapped_key(&row.wrapped_item_key, &row.ciphertext)?;
        let snapshot = AccountKeySnapshot::from_bytes(&plain)?;
        Ok(Some(AccountKeyPair::from_secret(snapshot.private_key)))
    }
}
