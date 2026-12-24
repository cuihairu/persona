//! MT-003: account keypair lifecycle on the service layer (MULTI_TENANT_ORG_DESIGN DR-2).
//!
//! The host generates the pair before registration, uploads the public key,
//! then seals the private key locally under the master key and hands it to
//! the sync capture seam so the account's other devices materialize the same
//! envelope.

use super::*;
use crate::sync::account_key::AccountKeyRepository;
use crate::sync::capture::SyncCapture;
use crate::sync::oplog::{ItemKind, OpType};
use std::sync::{Arc, Mutex};

/// store -> open round-trips the same keypair (public + secret bytes).
#[tokio::test]
async fn store_then_open_round_trips_keypair() {
    let (_db, service) = unlocked_service().await;
    let keypair = PersonaService::generate_account_keypair();
    let account_id = Uuid::new_v4().to_string();

    service
        .store_account_keypair(&account_id, &keypair)
        .await
        .unwrap();

    let opened = service
        .open_account_keypair(&account_id)
        .await
        .unwrap()
        .expect("stored keypair must open");
    assert_eq!(opened.public_bytes(), keypair.public_bytes());
    assert_eq!(opened.secret_bytes(), keypair.secret_bytes());
}

/// The public key is readable without unwrapping the private half; an
/// account that was never initialized yields None on both readers.
#[tokio::test]
async fn public_key_reads_and_unknown_account_is_none() {
    let (_db, service) = unlocked_service().await;
    let account_id = Uuid::new_v4().to_string();

    assert!(service
        .account_public_key(&account_id)
        .await
        .unwrap()
        .is_none());
    assert!(service
        .open_account_keypair(&account_id)
        .await
        .unwrap()
        .is_none());

    let keypair = PersonaService::generate_account_keypair();
    service
        .store_account_keypair(&account_id, &keypair)
        .await
        .unwrap();
    let public = service
        .account_public_key(&account_id)
        .await
        .unwrap()
        .expect("public key must be stored");
    assert_eq!(&public, keypair.public_bytes());
}

/// Re-storing under the same account id replaces the row (upsert): the
/// latest keypair is what opens afterwards.
#[tokio::test]
async fn restoring_same_account_replaces_the_row() {
    let (db, service) = unlocked_service().await;
    let account_id = Uuid::new_v4().to_string();

    let first = PersonaService::generate_account_keypair();
    service
        .store_account_keypair(&account_id, &first)
        .await
        .unwrap();
    let second = PersonaService::generate_account_keypair();
    service
        .store_account_keypair(&account_id, &second)
        .await
        .unwrap();

    let opened = service
        .open_account_keypair(&account_id)
        .await
        .unwrap()
        .expect("stored keypair must open");
    assert_eq!(opened.public_bytes(), second.public_bytes());

    // One row per account — the second store did not accumulate.
    let row = AccountKeyRepository::new(db)
        .find_by_account(&account_id)
        .await
        .unwrap()
        .expect("row exists");
    assert_eq!(row.public_key, second.public_bytes().to_vec());
}

/// Storing captures an `ItemKind::AccountKey` Put into the sync seam with
/// the sealed payload and its item key.
#[tokio::test]
async fn store_captures_account_key_put_into_sync() {
    type CaptureLog = Vec<(ItemKind, OpType, bool, bool)>;

    struct RecordingCapture(Arc<Mutex<CaptureLog>>);

    #[async_trait::async_trait]
    impl SyncCapture for RecordingCapture {
        async fn capture(
            &self,
            _item_id: Uuid,
            kind: ItemKind,
            op: OpType,
            ciphertext: Option<Vec<u8>>,
            item_key: Option<zeroize::Zeroizing<[u8; 32]>>,
            _deleted_at: Option<chrono::DateTime<chrono::Utc>>,
        ) {
            self.0
                .lock()
                .unwrap()
                .push((kind, op, ciphertext.is_some(), item_key.is_some()));
        }
    }

    let (_db, service) = unlocked_service().await;
    let log = Arc::new(Mutex::new(Vec::new()));
    service
        .attach_sync_capture(Some(Arc::new(RecordingCapture(log.clone()))))
        .await;

    let keypair = PersonaService::generate_account_keypair();
    service
        .store_account_keypair(&Uuid::new_v4().to_string(), &keypair)
        .await
        .unwrap();

    assert_eq!(
        *log.lock().unwrap(),
        vec![(ItemKind::AccountKey, OpType::Put, true, true)]
    );
}
