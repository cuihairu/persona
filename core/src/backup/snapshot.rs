//! Backup chain: VACUUM INTO physical snapshot → gzip → PERSENC1 encryption;
//! restore runs it in reverse.
//!
//! Restore = decrypt → magic-adaptive decompression → SQLite header check →
//! write the target path. No logical import code to write: a restored physical
//! snapshot is already the complete database (schema migrations run normally on
//! first open by the restoring side).
//!
//! `V1-BACKUP-003`: the payload inside the container is version-sniffed —
//! a bare SQLite header is the v1 (database-only) format, the
//! [`super::bundle::BUNDLE_MAGIC`] prefix is v2 and carries attachment file
//! bodies after the database bytes (at-rest bytes verbatim, so no keys are
//! needed to carry or restore them).

use super::bundle::{self, BundleEntry};
use super::file_crypto::{decrypt_bytes, encrypt_bytes, KdfParams};
use anyhow::{anyhow, Result};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use sqlx::{AssertSqlSafe, SqlitePool};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// An encrypted backup (in-memory bytes + metadata).
pub struct BackupBlob {
    pub bytes: Vec<u8>,
    pub size_bytes: u64,
    /// Hex digest of the ciphertext (the server's dedupe key and the download
    /// re-verification key).
    pub sha256: String,
}

/// Snapshot the database into `dest` (VACUUM INTO: the target must not exist;
/// the output is self-contained with no WAL dependency).
///
/// Prefer a bound parameter; if the driver rejects it, fall back to a
/// single-quote-escaped literal (the path-injection surface is closed by the
/// `''` escaping). Cannot run inside a transaction (a VACUUM restriction), so
/// callers must not wrap it in one.
///
/// Known pitfall (measured 2026-09): sqlx 0.8 returns Ok for VACUUM INTO on a
/// `sqlite::memory:` connection pool without ever writing anything to disk
/// (both SQLite itself and file-database paths behave normally) — in-memory
/// databases are unsuitable for the backup chain, and the production path
/// identities.db is always a file database. The output-existence check at the
/// end exists precisely to keep such silent failures from leaking an empty
/// backup.
pub async fn vault_snapshot(pool: &SqlitePool, dest: &Path) -> Result<()> {
    let dest_str = dest
        .to_str()
        .ok_or_else(|| anyhow!("snapshot path must be valid UTF-8"))?;
    if let Err(bind_error) = sqlx::query("VACUUM INTO ?1")
        .bind(dest_str)
        .execute(pool)
        .await
    {
        // Fallback: escaped literal (in a SQLite string literal only ' needs
        // escaping to ''); the path first goes through the ?1 bound attempt and
        // only reaches here once that has failed, the literal is escaped per
        // SQLite rules
        let escaped = dest_str.replace('\'', "''");
        sqlx::query(AssertSqlSafe(format!("VACUUM INTO '{escaped}'")))
            .execute(pool)
            .await
            .map_err(|error| {
                anyhow!("VACUUM INTO failed: {error} (bound-param attempt: {bind_error})")
            })?;
    }
    if !dest.exists() {
        anyhow::bail!("VACUUM INTO reported success but {dest_str} does not exist");
    }
    Ok(())
}

/// gzip compression (default level). The `io::Error` of an in-memory `Vec`
/// writer is not actually reachable.
pub fn gzip_bytes(data: Vec<u8>) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(data.len() / 2), Compression::default());
    encoder
        .write_all(&data)
        .and_then(|()| encoder.finish())
        .expect("in-memory gzip cannot fail")
}

/// Magic-adaptive decompression: decompress when the bytes start with `1f 8b`
/// (gzip), otherwise return them unchanged (tolerates uncompressed raw SQLite
/// bytes — e.g. old manually encrypted export files).
pub fn maybe_gunzip(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        let mut decoder = GzDecoder::new(data);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|error| anyhow!("gunzip failed: {error}"))?;
        Ok(out)
    } else {
        Ok(data.to_vec())
    }
}

/// Create an encrypted backup: snapshot → gzip → encrypt → sha256 (one chain).
/// Database-only payload (v1 shape) — attachment bodies are not carried.
pub async fn create_backup_bytes(
    pool: &SqlitePool,
    passphrase: &str,
    kdf: Option<KdfParams>,
) -> Result<BackupBlob> {
    create_backup_inner(pool, passphrase, kdf, None).await
}

/// Create an encrypted backup that also carries the attachment file bodies
/// (`V1-BACKUP-003`): the payload is the v2 bundle (snapshot database +
/// body entries after it). Bodies ride as their at-rest bytes verbatim —
/// encrypted attachments stay ciphertext inside the (itself encrypted)
/// container, and restore needs no keys.
///
/// `attachments_root` is the device's attachment blob root (the
/// `<vault dir>/attachments` convention both faces use). Bodies whose file
/// is missing on this device are skipped (the backup cannot invent them —
/// the metadata row still rides, so the post-restore state matches this
/// device); a file that exists but cannot be read fails the backup rather
/// than silently producing a lossy one.
pub async fn create_backup_bytes_with_attachments(
    pool: &SqlitePool,
    passphrase: &str,
    kdf: Option<KdfParams>,
    attachments_root: &Path,
) -> Result<BackupBlob> {
    create_backup_inner(pool, passphrase, kdf, Some(attachments_root)).await
}

async fn create_backup_inner(
    pool: &SqlitePool,
    passphrase: &str,
    kdf: Option<KdfParams>,
    attachments_root: Option<&Path>,
) -> Result<BackupBlob> {
    let dir = tempfile::tempdir()?;
    let snapshot_path = dir.path().join("snapshot.db");
    vault_snapshot(pool, &snapshot_path).await?;

    let raw = match attachments_root {
        Some(root) => {
            let entries = collect_attachment_entries(&snapshot_path, root).await?;
            let db = std::fs::read(&snapshot_path)
                .map_err(|error| anyhow!("failed to read snapshot: {error}"))?;
            drop(dir); // clean up the snapshot temp file as early as possible
            bundle::build(&db, &entries)?
        }
        None => {
            let raw = std::fs::read(&snapshot_path)
                .map_err(|error| anyhow!("failed to read snapshot: {error}"))?;
            drop(dir); // clean up the snapshot temp file as early as possible
            raw
        }
    };

    let gz = gzip_bytes(raw);
    let bytes = encrypt_bytes(&gz, passphrase, kdf)?;
    let size_bytes = bytes.len() as u64;
    let sha256 = hex_lower(&Sha256::digest(&bytes));
    Ok(BackupBlob {
        bytes,
        size_bytes,
        sha256,
    })
}

/// Read the snapshot copy's active attachment metadata and turn the blob
/// files it names into bundle entries. Queries the copy (not the live pool)
/// so the entry set is exactly consistent with the snapshot's rows; the
/// copy is opened with a delete-mode journal and closed before its bytes
/// are read, so no WAL sidecar can strand body data outside the file.
async fn collect_attachment_entries(snapshot_path: &Path, root: &Path) -> Result<Vec<BundleEntry>> {
    let options = SqliteConnectOptions::new()
        .filename(snapshot_path)
        .journal_mode(SqliteJournalMode::Delete);
    let pool = SqlitePool::connect_with(options).await?;
    let rows: Vec<(String, i64, String)> =
        sqlx::query_as("SELECT id, chunk_count, storage_path FROM attachments WHERE is_active = 1")
            .fetch_all(&pool)
            .await?;
    let chunk_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT attachment_id, storage_path FROM attachment_chunks ORDER BY attachment_id, chunk_index",
    )
    .fetch_all(&pool)
    .await?;
    pool.close().await;
    remove_sqlite_sidecars(snapshot_path);

    let mut paths: Vec<String> = Vec::new();
    for (id, chunk_count, storage_path) in &rows {
        if *chunk_count > 1 {
            for (chunk_id, chunk_path) in &chunk_rows {
                if chunk_id == id {
                    paths.push(chunk_path.clone());
                }
            }
        } else {
            paths.push(storage_path.clone());
        }
    }

    let mut entries = Vec::new();
    for relative in paths {
        if !bundle::is_safe_relative_path(&relative) {
            continue; // not a path our blob store writes — never bundle it
        }
        let file = root.join(&relative);
        match std::fs::read(&file) {
            Ok(data) => entries.push(BundleEntry {
                relative_path: relative,
                data,
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // body already absent on this device — metadata-only for it
            }
            Err(error) => {
                return Err(anyhow!(
                    "failed to read attachment body {}: {error}",
                    file.display()
                ));
            }
        }
    }
    Ok(entries)
}

fn remove_sqlite_sidecars(db_path: &Path) {
    for suffix in ["-wal", "-shm", "-journal"] {
        // suffix append, not a path join: "snapshot.db-wal", no separator
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(sidecar)); // absent sidecars are the norm
    }
}

/// Restore from an encrypted backup: decrypt → adaptive decompression →
/// format sniff → verification → write `dest`. This is the staging half of
/// a restore (`V1-BACKUP-004`): a v2 payload's attachment bodies are
/// hash-verified inside [`bundle::parse`] before anything is written, so a
/// corrupt body fails here with the live vault untouched. The returned plan
/// lists the bodies awaiting materialization — empty for v1 payloads and
/// for v2 payloads with no attachments. Apply it with
/// [`materialize_attachments`] only after the caller has swapped the vault
/// in, so a failed swap can never leave restored bodies clobbering the
/// previous vault's blob store.
///
/// Only produces the file; does not open the database or run migrations —
/// sequencing the swap/reopen is the caller's job (the CLI keeps a .bak before
/// swapping the file; the desktop side has connection-draining constraints, see
/// each implementation).
pub fn restore_backup_bytes(
    data: &[u8],
    passphrase: &str,
    dest: &Path,
) -> Result<Vec<BundleEntry>> {
    let decrypted = decrypt_bytes(data, passphrase)?;
    let plain = maybe_gunzip(&decrypted)?;

    let write_database = |db: &[u8]| -> Result<()> {
        if db.len() < SQLITE_HEADER.len() || &db[..SQLITE_HEADER.len()] != SQLITE_HEADER {
            anyhow::bail!("restored payload is not a SQLite database (header mismatch)");
        }
        std::fs::write(dest, db)
            .map_err(|error| anyhow!("failed to write restored database: {error}"))
    };

    if plain.starts_with(bundle::BUNDLE_MAGIC) {
        let parsed = bundle::parse(&plain)?;
        write_database(parsed.database)?;
        Ok(parsed.entries)
    } else {
        write_database(&plain)?;
        Ok(Vec::new())
    }
}

/// Materialize a staging plan's attachment bodies under `attachments_root`.
/// Bodies land at their at-rest bytes (encrypted attachments stay
/// encrypted — no keys involved). Path safety is re-checked here so a plan
/// kept in memory by the caller can never write outside the root, even
/// though parse already enforced it.
pub fn materialize_attachments(entries: &[BundleEntry], attachments_root: &Path) -> Result<()> {
    for entry in entries {
        if !bundle::is_safe_relative_path(&entry.relative_path) {
            anyhow::bail!(
                "refusing to materialize unsafe attachment path {:?}",
                entry.relative_path
            );
        }
        let target = attachments_root.join(&entry.relative_path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                anyhow!(
                    "failed to create attachment directory {}: {error}",
                    parent.display()
                )
            })?;
        }
        std::fs::write(&target, &entry.data).map_err(|error| {
            anyhow!(
                "failed to restore attachment body {}: {error}",
                target.display()
            )
        })?;
    }
    Ok(())
}

/// Same as [`restore_backup_bytes`] followed by
/// [`materialize_attachments`], as one call (`V1-BACKUP-004`). v1 payloads
/// restore identically (old backups keep working unchanged). A
/// mid-materialization failure removes the staged database again — the
/// live vault was never touched and no half-restored state remains.
pub fn restore_backup_bytes_with_attachments(
    data: &[u8],
    passphrase: &str,
    dest: &Path,
    attachments_root: Option<&Path>,
) -> Result<()> {
    let entries = restore_backup_bytes(data, passphrase, dest)?;
    if let Some(root) = attachments_root {
        if let Err(error) = materialize_attachments(&entries, root) {
            let _ = std::fs::remove_file(dest);
            return Err(error);
        }
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Identity, IdentityType};
    use crate::storage::repository::{IdentityRepository, Repository};
    use crate::storage::Database;

    fn fast_kdf() -> KdfParams {
        KdfParams {
            mem_kib: 8 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }

    #[test]
    fn gzip_round_trips_and_magic_detection() {
        let raw = b"SQLite format 3\0 some database bytes".to_vec();
        let gz = gzip_bytes(raw.clone());
        assert_eq!(&gz[..2], &[0x1f, 0x8b]);
        assert_eq!(maybe_gunzip(&gz).unwrap(), raw);
        // non-gzip bytes are returned as-is
        assert_eq!(maybe_gunzip(&raw).unwrap(), raw);
    }

    #[test]
    fn maybe_gunzip_reports_corrupt_stream() {
        let mut gz = gzip_bytes(b"payload".to_vec());
        gz.truncate(gz.len() - 4); // truncation corrupts the CRC/length
        assert!(maybe_gunzip(&gz).is_err());
    }

    #[tokio::test]
    async fn snapshot_preserves_rows_across_vacuum_into() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::from_file(dir.path().join("source.db"))
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let repo = IdentityRepository::new(db.clone());
        let identity = Identity::new("Backup Source".to_owned(), IdentityType::Personal);
        let created = repo.create(&identity).await.unwrap();

        let snapshot_path = dir.path().join("snapshot.db");
        vault_snapshot(db.pool(), &snapshot_path).await.unwrap();
        assert!(snapshot_path.exists());

        // The snapshot is self-contained SQLite: the rows survive a reopen
        let reopened = Database::from_file(&snapshot_path).await.unwrap();
        let repo2 = IdentityRepository::new(reopened.clone());
        let fetched = repo2.find_by_id(&created.id).await.unwrap();
        assert!(fetched.is_some(), "snapshot must preserve rows");

        // VACUUM INTO refuses to overwrite an existing target
        assert!(vault_snapshot(db.pool(), &snapshot_path).await.is_err());
    }

    #[tokio::test]
    async fn create_then_restore_round_trips_a_working_database() {
        // from_file rather than in_memory: VACUUM INTO on an in-memory
        // database silently has no effect with sqlx (see the vault_snapshot
        // comment); the backup chain only works with file databases
        let dir = tempfile::tempdir().unwrap();
        let db = Database::from_file(dir.path().join("source.db"))
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let repo = IdentityRepository::new(db.clone());
        let identity = Identity::new("Roundtrip".to_owned(), IdentityType::Personal);
        let created = repo.create(&identity).await.unwrap();

        let blob = create_backup_bytes(db.pool(), "backup-pass", Some(fast_kdf()))
            .await
            .unwrap();
        assert_eq!(blob.size_bytes, blob.bytes.len() as u64);
        assert_eq!(blob.sha256.len(), 64);
        // No plaintext trace survives in the ciphertext (the name itself is
        // not separately encrypted, but the whole snapshot is encrypted+gzip)
        assert!(!blob
            .bytes
            .windows(b"Roundtrip".len())
            .any(|w| w == b"Roundtrip"));

        let restored_dir = tempfile::tempdir().unwrap();
        let restored_path = restored_dir.path().join("restored.db");
        restore_backup_bytes(&blob.bytes, "backup-pass", &restored_path).unwrap();

        let restored = Database::from_file(&restored_path).await.unwrap();
        let repo2 = IdentityRepository::new(restored.clone());
        let fetched = repo2.find_by_id(&created.id).await.unwrap();
        assert!(
            fetched.is_some(),
            "restored database must contain the identity"
        );
    }

    /// sqlx returns Ok for VACUUM INTO on a `:memory:` pool without ever
    /// writing anything to disk — the output check must turn that kind of
    /// silent failure into an explicit error (this behavior is borrowed as
    /// a natural fault injection).
    #[tokio::test]
    async fn snapshot_surfaces_silent_vacuum_failure() {
        let db = Database::in_memory().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("silent.db");
        let err = vault_snapshot(db.pool(), &dest).await.unwrap_err();
        assert!(
            err.to_string().contains("does not exist"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn restore_rejects_wrong_passphrase_and_non_sqlite_payload() {
        // Hand-build a backup that "decrypts fine but is not SQLite inside"
        // (an encrypted plaintext)
        let encrypted = encrypt_bytes(b"not a database", "pw", Some(fast_kdf())).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.db");
        let err = restore_backup_bytes(&encrypted, "pw", &dest).unwrap_err();
        assert!(err.to_string().contains("not a SQLite database"));
        assert!(
            !dest.exists(),
            "failed restore must not leave a partial file"
        );

        let err = restore_backup_bytes(&encrypted, "wrong", &dest).unwrap_err();
        assert!(err.to_string().contains("Decryption failed"));
    }

    // ---------------- v2 bundle (attachments in the backup) ----------------

    /// Seed one identity + one credential row the attachments FK points at,
    /// then store one plaintext and one at-rest-encrypted body.
    async fn seeded_vault_with_attachments(
        db_path: &Path,
        blob_root: &Path,
        plain_body: &[u8],
        secret_body: &[u8],
    ) -> (Database, uuid::Uuid, uuid::Uuid) {
        use crate::storage::blob::{AttachmentManager, BlobStore};
        use crate::storage::AttachmentRepository;

        let db = Database::from_file(db_path).await.unwrap();
        db.migrate().await.unwrap();
        let identity_id = uuid::Uuid::new_v4();
        let credential_id = uuid::Uuid::new_v4();
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO identities (
              id, name, identity_type, tags, attributes, created_at, updated_at, is_active
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(identity_id.to_string())
        .bind("Backup Fixture")
        .bind("personal")
        .bind("[]")
        .bind("{}")
        .bind(&now)
        .bind(&now)
        .bind(true)
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query(
            r#"
            INSERT INTO credentials (
              id, identity_id, name, credential_type, security_level, encrypted_data,
              tags, metadata, created_at, updated_at, is_active, is_favorite
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(credential_id.to_string())
        .bind(identity_id.to_string())
        .bind("Attach Host")
        .bind("password")
        .bind("medium")
        .bind(vec![0u8; 16])
        .bind("[]")
        .bind("{}")
        .bind(&now)
        .bind(&now)
        .bind(true)
        .bind(false)
        .execute(db.pool())
        .await
        .unwrap();

        let manager = AttachmentManager::new(
            AttachmentRepository::new(db.clone()),
            BlobStore::new(blob_root),
        );
        manager.init().await.unwrap();

        let plain_file = db_path.with_extension("body-plain.bin");
        std::fs::write(&plain_file, plain_body).unwrap();
        manager
            .store(&plain_file, credential_id, false, None)
            .await
            .unwrap();

        let secret_file = db_path.with_extension("body-secret.bin");
        std::fs::write(&secret_file, secret_body).unwrap();
        let key: [u8; 32] = *b"0123456789abcdef0123456789abcdef";
        manager
            .store(&secret_file, credential_id, true, Some(&key))
            .await
            .unwrap();

        (db, identity_id, credential_id)
    }

    fn body_blob_paths(
        db_path: &Path,
        blob_root: &Path,
        credential_id: &uuid::Uuid,
    ) -> Vec<PathBuf> {
        // the storage roots the manager picked for our two bodies
        let att_dir = blob_root.join(credential_id.to_string());
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&att_dir)
            .expect("blob dir per credential")
            .map(|e| e.unwrap().path())
            .flat_map(|p| {
                // nested attachment-id dirs hold the actual files
                if p.is_dir() {
                    std::fs::read_dir(&p)
                        .unwrap()
                        .map(|e| e.unwrap().path())
                        .collect::<Vec<_>>()
                } else {
                    vec![p]
                }
            })
            .collect();
        paths.sort();
        assert_eq!(paths.len(), 2, "two bodies stored under {att_dir:?}");
        let _ = db_path;
        paths
    }

    #[tokio::test]
    async fn v2_backup_carries_bodies_without_exposing_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("source.db");
        let blob_root = dir.path().join("blobs");
        let plain_body = b"attachment body bytes in the backup".to_vec();
        let secret_body = b"secret attachment body".to_vec();
        let (db, _identity, credential_id) =
            seeded_vault_with_attachments(&db_path, &blob_root, &plain_body, &secret_body).await;
        let at_rest = body_blob_paths(&db_path, &blob_root, &credential_id);

        let blob =
            create_backup_bytes_with_attachments(db.pool(), "pw", Some(fast_kdf()), &blob_root)
                .await
                .unwrap();
        db.close().await;

        // container-level: no plaintext body bytes in the ciphertext
        for body in [&plain_body, &secret_body] {
            assert!(
                !blob.bytes.windows(body.len()).any(|w| w == body.as_slice()),
                "plaintext body leaked through the encrypted container"
            );
        }

        // payload-level: the v2 bundle carries both bodies, each exactly as
        // stored at rest (plaintext stays plaintext, encrypted stays ciphertext)
        let decrypted = decrypt_bytes(&blob.bytes, "pw").unwrap();
        let plain = maybe_gunzip(&decrypted).unwrap();
        assert!(plain.starts_with(bundle::BUNDLE_MAGIC), "v2 payload magic");
        let parsed = bundle::parse(&plain).unwrap();
        assert_eq!(parsed.entries.len(), 2, "both bodies ride the bundle");
        let mut bundled_bytes: Vec<Vec<u8>> =
            parsed.entries.iter().map(|e| e.data.clone()).collect();
        bundled_bytes.sort();
        let mut rest_bytes: Vec<Vec<u8>> =
            at_rest.iter().map(|p| std::fs::read(p).unwrap()).collect();
        rest_bytes.sort();
        assert_eq!(bundled_bytes, rest_bytes, "bodies ride their at-rest bytes");
        assert!(
            bundled_bytes.contains(&plain_body),
            "plaintext-at-rest body rides verbatim"
        );
        assert!(
            !bundled_bytes.contains(&secret_body),
            "at-rest-encrypted body must not appear as plaintext inside the payload"
        );
        // database part: valid sqlite with the rows
        assert!(parsed.database.starts_with(SQLITE_HEADER));

        // legacy create stays v1: bare SQLite payload, no magic
        let db2 = Database::from_file(&db_path).await.unwrap();
        let legacy = create_backup_bytes(db2.pool(), "pw", Some(fast_kdf()))
            .await
            .unwrap();
        db2.close().await;
        let legacy_plain = maybe_gunzip(&decrypt_bytes(&legacy.bytes, "pw").unwrap()).unwrap();
        assert!(legacy_plain.starts_with(SQLITE_HEADER), "v1 payload");
    }

    #[tokio::test]
    async fn v2_restore_materializes_bodies_and_keeps_old_format_working() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("source.db");
        let blob_root = dir.path().join("blobs");
        let plain_body = b"byte-identical restore body".to_vec();
        let secret_body = b"secret body".to_vec();
        let (db, _identity_id, credential_id) =
            seeded_vault_with_attachments(&db_path, &blob_root, &plain_body, &secret_body).await;
        let at_rest = body_blob_paths(&db_path, &blob_root, &credential_id);
        let blob =
            create_backup_bytes_with_attachments(db.pool(), "pw", Some(fast_kdf()), &blob_root)
                .await
                .unwrap();
        db.close().await;

        // v2 restore into a fresh vault + blob root: bodies land byte-identical
        let restore_dir = tempfile::tempdir().unwrap();
        let dest = restore_dir.path().join("restored.db");
        let restored_root = restore_dir.path().join("blobs");
        restore_backup_bytes_with_attachments(&blob.bytes, "pw", &dest, Some(&restored_root))
            .unwrap();
        for original in &at_rest {
            let relative = original.strip_prefix(&blob_root).unwrap();
            let restored = restored_root.join(relative);
            assert_eq!(
                std::fs::read(&restored).unwrap(),
                std::fs::read(original).unwrap(),
                "body bytes must survive the round trip exactly"
            );
        }

        // the restored vault's AttachmentManager can serve the plaintext body
        // through the normal read path (decryption chain intact after restore)
        {
            use crate::storage::blob::{AttachmentManager, BlobStore};
            use crate::storage::AttachmentRepository;
            let db = Database::from_file(&dest).await.unwrap();
            let manager = AttachmentManager::new(
                AttachmentRepository::new(db.clone()),
                BlobStore::new(&restored_root),
            );
            let ids: Vec<(String,)> =
                sqlx::query_as("SELECT id FROM attachments WHERE is_active = 1 ORDER BY filename")
                    .fetch_all(db.pool())
                    .await
                    .unwrap();
            assert_eq!(ids.len(), 2, "metadata rows restored");
            let plaintext_row = &ids[0]; // filename ordering puts body-plain first
            let bytes = manager
                .retrieve(
                    &uuid::Uuid::parse_str(&plaintext_row.0).unwrap(),
                    false,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(bytes, plain_body);
        }

        // root=None: database restores, bodies verified then dropped
        let dest2 = restore_dir.path().join("restored-none.db");
        restore_backup_bytes_with_attachments(&blob.bytes, "pw", &dest2, None).unwrap();
        assert!(dest2.exists());

        // v1 payload + root: old backups keep restoring, nothing materialized
        let legacy = {
            let db2 = Database::from_file(&db_path).await.unwrap();
            let b = create_backup_bytes(db2.pool(), "pw", Some(fast_kdf()))
                .await
                .unwrap();
            db2.close().await;
            b
        };
        let dest3 = restore_dir.path().join("restored-legacy.db");
        restore_backup_bytes_with_attachments(&legacy.bytes, "pw", &dest3, Some(&restored_root))
            .unwrap();
        assert!(dest3.exists());
    }

    #[tokio::test]
    async fn v2_corrupt_body_fails_restore_before_the_vault_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("source.db");
        let blob_root = dir.path().join("blobs");
        let (db, _identity, _credential) = seeded_vault_with_attachments(
            &db_path,
            &blob_root,
            b"honest body bytes",
            b"other body",
        )
        .await;
        let blob =
            create_backup_bytes_with_attachments(db.pool(), "pw", Some(fast_kdf()), &blob_root)
                .await
                .unwrap();
        db.close().await;

        // tamper: flip one byte inside a bundled body, re-pack the container
        let decrypted = decrypt_bytes(&blob.bytes, "pw").unwrap();
        let mut plain = maybe_gunzip(&decrypted).unwrap();
        assert!(plain.starts_with(bundle::BUNDLE_MAGIC));
        let last_body_byte = plain.len() - 1 - 32; // last body byte of the last entry
        plain[last_body_byte] ^= 0xff;
        let tampered = encrypt_bytes(&gzip_bytes(plain), "pw", Some(fast_kdf())).unwrap();

        let restore_dir = tempfile::tempdir().unwrap();
        let dest = restore_dir.path().join("restored.db");
        let restored_root = restore_dir.path().join("blobs");
        let err =
            restore_backup_bytes_with_attachments(&tampered, "pw", &dest, Some(&restored_root))
                .unwrap_err();
        assert!(
            err.to_string().contains("corrupt"),
            "corruption must be reported: {err}"
        );
        assert!(!dest.exists(), "no staged vault file may survive");
        assert!(
            std::fs::read_dir(&restored_root).is_err(),
            "no body file may be materialized by a failed restore"
        );

        // and the honest original still restores after the failed attempt
        restore_backup_bytes_with_attachments(&blob.bytes, "pw", &dest, Some(&restored_root))
            .unwrap();
        assert!(dest.exists());
    }

    #[tokio::test]
    async fn two_phase_restore_returns_the_plan_at_staging_and_materializes_after() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("source.db");
        let blob_root = dir.path().join("blobs");
        let plain_body = b"two phase body".to_vec();
        let secret_body = b"second body".to_vec();
        let (db, _identity_id, credential_id) =
            seeded_vault_with_attachments(&db_path, &blob_root, &plain_body, &secret_body).await;
        let at_rest = body_blob_paths(&db_path, &blob_root, &credential_id);
        let blob =
            create_backup_bytes_with_attachments(db.pool(), "pw", Some(fast_kdf()), &blob_root)
                .await
                .unwrap();
        db.close().await;

        // staging: the database file lands, the plan comes back, and nothing
        // is materialized yet — this is exactly what the CLI/desktop swap
        // sequencing relies on (V1-BACKUP-004)
        let restore_dir = tempfile::tempdir().unwrap();
        let dest = restore_dir.path().join("restored.db");
        let restored_root = restore_dir.path().join("blobs");
        let plan = restore_backup_bytes(&blob.bytes, "pw", &dest).unwrap();
        assert_eq!(plan.len(), 2, "both bodies await materialization");
        assert!(dest.exists());
        assert!(
            std::fs::read_dir(&restored_root).is_err(),
            "staging must not write any body file"
        );

        // post-swap materialization: byte-identical bodies under the new root
        materialize_attachments(&plan, &restored_root).unwrap();
        let mut planned_bytes: Vec<Vec<u8>> = plan.iter().map(|e| e.data.clone()).collect();
        planned_bytes.sort();
        let mut landed_bytes: Vec<Vec<u8>> =
            at_rest.iter().map(|p| std::fs::read(p).unwrap()).collect();
        landed_bytes.sort();
        assert_eq!(planned_bytes, landed_bytes, "bodies land at-rest verbatim");

        // v1 staging yields an empty plan (old backups restore as before)
        let legacy = {
            let db2 = Database::from_file(&db_path).await.unwrap();
            let b = create_backup_bytes(db2.pool(), "pw", Some(fast_kdf()))
                .await
                .unwrap();
            db2.close().await;
            b
        };
        let legacy_dest = restore_dir.path().join("legacy.db");
        let legacy_plan = restore_backup_bytes(&legacy.bytes, "pw", &legacy_dest).unwrap();
        assert!(legacy_plan.is_empty(), "v1 payloads carry no bodies");

        // a kept-around plan can never be tricked into writing outside the root
        let evil = vec![BundleEntry {
            relative_path: "../escape.bin".to_string(),
            data: b"x".to_vec(),
        }];
        let err = materialize_attachments(&evil, &restored_root).unwrap_err();
        assert!(err.to_string().contains("unsafe"), "got: {err}");
        assert!(!restore_dir.path().join("escape.bin").exists());
    }
}
