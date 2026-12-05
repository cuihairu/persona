//! Whole-database encrypted backup (phase one, client side).
//!
//! Backup chain = VACUUM INTO physical snapshot → gzip → PERSENC1 encryption:
//! - a physical snapshot loses nothing (the users verification subtree,
//!   wrapped_item_key, passkey private keys, change_history and audit rows are
//!   all captured) and needs no passphrase unlock — it is a file-level op;
//! - the byte stream is always gzipped before encryption (ciphertext is
//!   incompressible);
//! - PERSENC1 is byte-level interchangeable with the CLI `--encrypt` export
//!   format (see [`file_crypto`]).
//!
//! The server (persona-server `/api/v1/backups`) only ever sees ciphertext and
//! metadata. Attachment file bodies ride new-format backups when the caller
//! passes the device's blob root (`create_backup_bytes_with_attachments`,
//! `V1-BACKUP-003`): the v2 payload is the database snapshot followed by the
//! bodies at their at-rest bytes, all inside the PERSENC1 container. v1
//! payloads (database-only) keep restoring unchanged.

pub mod bundle;
pub mod client;
pub mod file_crypto;
mod restore;
pub mod snapshot;

pub use bundle::{Bundle, BundleEntry, BUNDLE_MAGIC};
pub use client::{BackupClient, BackupMeta, BackupPage, DownloadedBackup, PushResult};
pub use file_crypto::{decrypt_bytes, encrypt_bytes, is_persona_encrypted, KdfParams};
pub use restore::{ReplacedVault, StagedVaultRestore};
pub use snapshot::{
    create_backup_bytes, create_backup_bytes_with_attachments, materialize_attachments,
    restore_backup_bytes, restore_backup_bytes_with_attachments, BackupBlob,
};
