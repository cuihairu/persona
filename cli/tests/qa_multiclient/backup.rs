use super::*;

// --------------------------------------------------- V1-BACKUP-001/002/003/004

/// The backup/restore promise, pinned end to end (todos V1-BACKUP-001/002
/// define it in docs/src/{zh/,}user/security.md; V1-BACKUP-003/004 extend it
/// to attachment bodies; this test is their executable form): a real
/// `persona backup restore --file` subprocess swaps the vault; the promised
/// material (identities, credentials, attachment metadata) reads back from
/// the restored database both in place and at a brand-new path; the backup
/// ciphertext never contains attachment body plaintext (bodies ride new-format
/// backups inside the encryption container, at their at-rest bytes) and a
/// snapshot's plaintext never contains them; restore materializes the carried
/// bodies byte-identically under `<vault dir>/attachments` after the swap;
/// a corrupted body fails the restore with the original vault
/// byte-identical and no partial file left behind.
#[tokio::test]
async fn qa010_backup_restore_round_trip_and_failures_keep_the_original_vault() {
    use persona_core::backup::snapshot::{gzip_bytes, maybe_gunzip};
    use persona_core::backup::{
        create_backup_bytes_with_attachments, decrypt_bytes, encrypt_bytes,
        materialize_attachments, restore_backup_bytes, KdfParams,
    };
    use persona_core::storage::blob::{AttachmentManager, BlobStore};
    use persona_core::storage::AttachmentRepository;
    use persona_core::Repository as _;

    let fast_kdf = || KdfParams {
        mem_kib: 8 * 1024,
        iterations: 3,
        parallelism: 1,
    };
    let rig = seed_rig("qa010").await;
    let vault = rig.db_path.clone();

    // An attachment whose body lives outside the database (the blob root):
    // its metadata row rides every backup; its bytes must never appear in a
    // snapshot's plaintext.
    let body = b"attachment body bytes that must not enter the vault".to_vec();
    let body_file = rig._dir.path().join("attachment-body.bin");
    std::fs::write(&body_file, &body).expect("write the attachment body");
    let blob_root = rig._dir.path().join("blobs");
    {
        let db = Database::from_file(&vault).await.expect("open vault");
        let manager = AttachmentManager::new(
            AttachmentRepository::new(db.clone()),
            BlobStore::new(&blob_root),
        );
        manager.init().await.expect("init blob store");
        let desktop = desktop_host(&rig).await;
        let identity = identity_a_id(&rig);
        let cred = desktop
            .create_credential(
                identity,
                "Attach Host".to_string(),
                CredentialType::Password,
                SecurityLevel::High,
                &CredentialData::Password(persona_core::models::PasswordCredentialData {
                    password: "pw-attach".to_string(),
                    email: Some("alice@example.com".to_string()),
                    security_questions: vec![],
                }),
            )
            .await
            .expect("desktop host face must create the attachment host");
        manager
            .store(&body_file, cred.id, false, None)
            .await
            .expect("store the attachment body");
    }

    // The physical snapshot must not contain the body bytes (metadata only).
    {
        let db = Database::from_file(&vault).await.expect("reopen vault");
        let snapshot = rig._dir.path().join("probe-snapshot.db");
        persona_core::backup::snapshot::vault_snapshot(db.pool(), &snapshot)
            .await
            .expect("snapshot the vault");
        let raw = std::fs::read(&snapshot).expect("read the snapshot");
        assert!(
            !raw.windows(body.len()).any(|w| w == body.as_slice()),
            "attachment body bytes leaked into the physical snapshot on {}",
            rig.db_path.display()
        );
    }

    let backup_pass = "qa-rig-backup-pin";
    let ciphertext = rig._dir.path().join("qa010-backup.bin");
    {
        let db = Database::from_file(&vault).await.expect("open vault");
        let blob = create_backup_bytes_with_attachments(
            db.pool(),
            backup_pass,
            Some(fast_kdf()),
            &blob_root,
        )
        .await
        .expect("create the backup");
        std::fs::write(&ciphertext, &blob.bytes).expect("write the backup ciphertext");
        // container-level: the backup ciphertext never shows body plaintext —
        // bodies ride the v2 payload inside the PERSENC1 container
        assert!(
            !blob.bytes.windows(body.len()).any(|w| w == body.as_slice()),
            "attachment body plaintext leaked into the backup ciphertext on {}",
            rig.db_path.display()
        );
        // format-level: a v2 payload (bundle magic) carrying the body
        let plain = maybe_gunzip(&decrypt_bytes(&blob.bytes, backup_pass).expect("decrypt backup"))
            .expect("decompress the backup payload");
        assert!(
            plain.starts_with(persona_core::backup::BUNDLE_MAGIC),
            "new backups must carry the v2 bundle magic"
        );
        assert!(
            plain.windows(body.len()).any(|w| w == body.as_slice()),
            "the v2 payload must carry the body (inside the container)"
        );
    }

    // 1) Real CLI restore over the live vault path (verify-then-swap, .bak).
    let out = persona_cmd(&rig.ws, &rig.home)
        .args(["backup", "restore", "--file"])
        .arg(&ciphertext)
        .arg("--yes")
        .args(["--passphrase-env", "PERSONA_QA_BACKUP_PW"])
        .env("PERSONA_QA_BACKUP_PW", backup_pass)
        .env_remove("PERSONA_SERVER_URL")
        .env_remove("PERSONA_SERVER_TOKEN")
        .output()
        .expect("spawn persona backup restore");
    assert!(
        out.status.success(),
        "cli client (backup restore) failed on {}: {} {}",
        rig.db_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let bak = vault.with_extension("bak");
    assert!(
        bak.exists(),
        "a successful restore must keep a .bak of the previous vault on {}",
        rig.db_path.display()
    );
    assert!(
        !vault.with_extension("restore.tmp").exists(),
        "the staged restore file must not survive the swap on {}",
        rig.db_path.display()
    );

    // 1b) The carried body materialized under <vault dir>/attachments after
    //     the swap (V1-BACKUP-004): same bytes that were stored, at the
    //     metadata row's storage_path relative to that root.
    {
        let db = Database::from_file(&vault)
            .await
            .expect("open restored vault");
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT storage_path, credential_id FROM attachments WHERE is_active = 1",
        )
        .fetch_all(db.pool())
        .await
        .expect("read storage paths from the restored vault");
        assert_eq!(rows.len(), 1, "exactly the seeded attachment");
        let attachments_root = vault
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("attachments");
        let materialized = attachments_root.join(&rows[0].0);
        assert_eq!(
            std::fs::read(&materialized).unwrap_or_else(|e| panic!(
                "body must materialize at {}: {e}",
                materialized.display()
            )),
            body,
            "materialized body must be byte-identical on {}",
            rig.db_path.display()
        );
    }

    // 2) The restored vault reads back in place: identities, credentials and
    //    attachment metadata (the promised material).
    {
        let db = Database::from_file(&vault)
            .await
            .expect("reopen restored vault");
        let identity = identity_a_id(&rig);
        let attachments = sqlx::query_as::<_, (String, String, i64)>(
            "SELECT filename, mime_type, size FROM attachments WHERE credential_id = ?",
        )
        .bind(
            sqlx::query_scalar::<_, String>(
                "SELECT id FROM credentials WHERE name = 'Attach Host' LIMIT 1",
            )
            .fetch_one(db.pool())
            .await
            .expect("the attachment host credential must survive the restore"),
        )
        .fetch_all(db.pool())
        .await
        .expect("read attachment metadata from the restored vault");
        assert_eq!(attachments.len(), 1, "attachment metadata must survive");
        assert_eq!(
            attachments[0].2,
            body.len() as i64,
            "metadata size must match"
        );
        let _ = persona_core::storage::IdentityRepository::new(db.clone())
            .find_by_id(&identity)
            .await
            .expect("read identity from the restored vault")
            .unwrap_or_else(|| {
                panic!(
                    "identity {} missing from the restored vault on {}",
                    identity,
                    rig.db_path.display()
                )
            });
    }

    // 3) A brand-new path opens the same backup and reads the same material,
    //    with the staged-then-materialized two-phase flow.
    {
        let fresh = rig._dir.path().join("fresh-restore.db");
        let blob = std::fs::read(&ciphertext).expect("read the ciphertext");
        let plan =
            restore_backup_bytes(&blob, backup_pass, &fresh).expect("restore to the new path");
        assert_eq!(plan.len(), 1, "the v2 plan carries the one body");
        let fresh_root = rig._dir.path().join("fresh-attachments");
        materialize_attachments(&plan, &fresh_root).expect("materialize at the new path");
        let materialized = fresh_root.join(&plan[0].relative_path);
        assert_eq!(
            std::fs::read(&materialized).unwrap_or_else(|e| panic!(
                "body must materialize at {}: {e}",
                materialized.display()
            )),
            body,
            "new-path body must be byte-identical"
        );
        let db = Database::from_file(&fresh)
            .await
            .expect("open the new-path vault");
        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM credentials")
            .fetch_one(db.pool())
            .await
            .expect("count credentials in the new-path vault");
        assert!(
            count >= 2,
            "the new-path restore must carry the seeded credentials, got {count}"
        );
    }

    // 4) Wrong backup passphrase: the CLI fails and the vault is untouched.
    //    Baseline = the bytes the successful restore left in place.
    let vault_before = std::fs::read(&vault).expect("read the vault");
    let wrong_out = persona_cmd(&rig.ws, &rig.home)
        .args(["backup", "restore", "--file"])
        .arg(&ciphertext)
        .arg("--yes")
        .args(["--passphrase-env", "PERSONA_QA_BACKUP_PW"])
        .env("PERSONA_QA_BACKUP_PW", "definitely-wrong")
        .env_remove("PERSONA_SERVER_URL")
        .env_remove("PERSONA_SERVER_TOKEN")
        .output()
        .expect("spawn persona backup restore with a wrong passphrase");
    assert!(
        !wrong_out.status.success(),
        "a wrong backup passphrase must fail the restore on {}",
        rig.db_path.display()
    );
    assert!(
        std::fs::read(&vault).expect("read the vault").as_slice() == vault_before,
        "a failed restore must leave the vault byte-identical on {}",
        rig.db_path.display()
    );

    // 5) Corrupted input: truncated ciphertext fails the same way.
    let truncated = rig._dir.path().join("qa010-truncated.bin");
    let full = std::fs::read(&ciphertext).expect("read the ciphertext");
    std::fs::write(&truncated, &full[..full.len() / 2]).expect("write the truncated copy");
    let corrupt_out = persona_cmd(&rig.ws, &rig.home)
        .args(["backup", "restore", "--file"])
        .arg(&truncated)
        .arg("--yes")
        .args(["--passphrase-env", "PERSONA_QA_BACKUP_PW"])
        .env("PERSONA_QA_BACKUP_PW", backup_pass)
        .env_remove("PERSONA_SERVER_URL")
        .env_remove("PERSONA_SERVER_TOKEN")
        .output()
        .expect("spawn persona backup restore with corrupted input");
    assert!(
        !corrupt_out.status.success(),
        "corrupted backup input must fail the restore on {}",
        rig.db_path.display()
    );
    assert!(
        std::fs::read(&vault).expect("read the vault").as_slice() == vault_before,
        "a corrupted restore must leave the vault byte-identical on {}",
        rig.db_path.display()
    );
    assert!(
        !vault.with_extension("restore.tmp").exists(),
        "a failed restore must not leave a staged file on {}",
        rig.db_path.display()
    );

    // 5b) Corrupted attachment body (V1-BACKUP-004): a valid container around
    //     a tampered body must fail the CLI restore at the staging step —
    //     the body hash is verified before anything is written — so the
    //     original vault stays byte-identical and no body file materializes.
    {
        let decrypted = decrypt_bytes(&full, backup_pass).expect("decrypt for tampering");
        let mut plain = maybe_gunzip(&decrypted).expect("decompress for tampering");
        let last_body_byte = plain.len() - 1 - 32; // last body byte, before its sha256
        plain[last_body_byte] ^= 0xff;
        let tampered_path = rig._dir.path().join("qa010-tampered-body.bin");
        std::fs::write(
            &tampered_path,
            encrypt_bytes(&gzip_bytes(plain), backup_pass, Some(fast_kdf()))
                .expect("re-encrypt the tampered payload"),
        )
        .expect("write the tampered ciphertext");
        let body_out = persona_cmd(&rig.ws, &rig.home)
            .args(["backup", "restore", "--file"])
            .arg(&tampered_path)
            .arg("--yes")
            .args(["--passphrase-env", "PERSONA_QA_BACKUP_PW"])
            .env("PERSONA_QA_BACKUP_PW", backup_pass)
            .env_remove("PERSONA_SERVER_URL")
            .env_remove("PERSONA_SERVER_TOKEN")
            .output()
            .expect("spawn persona backup restore with a tampered body");
        assert!(
            !body_out.status.success(),
            "a tampered attachment body must fail the restore on {}",
            rig.db_path.display()
        );
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&body_out.stdout),
            String::from_utf8_lossy(&body_out.stderr)
        );
        assert!(
            combined.contains("corrupt"),
            "the tampered body must be reported as corruption, got: {combined}"
        );
        assert!(
            std::fs::read(&vault).expect("read the vault").as_slice() == vault_before,
            "a tampered-body restore must leave the vault byte-identical on {}",
            rig.db_path.display()
        );
        assert!(
            !vault.with_extension("restore.tmp").exists(),
            "a tampered-body restore must not leave a staged file on {}",
            rig.db_path.display()
        );
        // the successful earlier restore's materialized body must survive
        // untouched (no half-applied state from the failed attempt)
        let attachments_root = vault
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("attachments");
        let db = Database::from_file(&vault).await.expect("open the vault");
        let paths: Vec<(String,)> =
            sqlx::query_as("SELECT storage_path FROM attachments WHERE is_active = 1")
                .fetch_all(db.pool())
                .await
                .expect("read storage paths");
        for (storage_path,) in &paths {
            let body_file = attachments_root.join(storage_path);
            assert!(
                body_file.exists(),
                "the failed restore must not disturb materialized bodies at {}",
                body_file.display()
            );
        }
    }

    // 6) Legacy backups: an uncompressed encrypted export (no gzip) restores
    //    through the same magic-adaptive path.
    {
        let legacy = rig._dir.path().join("qa010-legacy.bin");
        let raw = b"SQLite format 3\0 legacy plain database bytes".to_vec();
        std::fs::write(
            &legacy,
            encrypt_bytes(&raw, backup_pass, Some(fast_kdf())).expect("encrypt legacy"),
        )
        .expect("write the legacy ciphertext");
        let dest = rig._dir.path().join("legacy-restore.db");
        restore_backup_bytes(
            &std::fs::read(&legacy).expect("read legacy"),
            backup_pass,
            &dest,
        )
        .expect("restore the legacy export");
        assert_eq!(
            std::fs::read(&dest).expect("read legacy restore"),
            raw,
            "the legacy export must restore byte-identical"
        );
    }
}
