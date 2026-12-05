use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tempfile::TempPath;

use super::{materialize_attachments, restore_backup_bytes, BundleEntry};

/// A verified backup staged beside its target database file.
pub struct StagedVaultRestore {
    target: PathBuf,
    database: TempPath,
    attachments: Vec<BundleEntry>,
}

/// A replaced database and its verified attachment bodies awaiting installation.
pub struct ReplacedVault {
    directory: PathBuf,
    backup_copy: Option<PathBuf>,
    attachments: Vec<BundleEntry>,
}

impl StagedVaultRestore {
    /// Verify the backup in a private temporary file without touching the current vault.
    pub fn prepare(data: &[u8], passphrase: &str, target: &Path) -> Result<Self> {
        let database = tempfile::Builder::new()
            .prefix(".persona-restore-")
            .tempfile_in(vault_directory(target))
            .context("failed to create a temporary restore file")?
            .into_temp_path();
        let attachments = restore_backup_bytes(data, passphrase, &database)?;
        Ok(Self {
            target: target.to_owned(),
            database,
            attachments,
        })
    }

    /// Save the previous vault as `.bak` and replace the database after the host drains its connections.
    pub fn replace(self) -> Result<ReplacedVault> {
        let directory = vault_directory(&self.target);
        let backup_copy = if self.target.try_exists()? {
            let backup_path = self.target.with_extension("bak");
            anyhow::ensure!(
                backup_path != self.target,
                "vault path already has a .bak extension"
            );
            let staged_backup = tempfile::Builder::new()
                .prefix(".persona-backup-copy-")
                .tempfile_in(directory)
                .context("failed to stage a copy of the current vault")?
                .into_temp_path();
            fs::copy(&self.target, &staged_backup)
                .with_context(|| format!("failed to back up {} first", self.target.display()))?;
            staged_backup.persist(&backup_path).with_context(|| {
                format!(
                    "failed to save the previous vault at {}",
                    backup_path.display()
                )
            })?;
            Some(backup_path)
        } else {
            None
        };
        self.database.persist(&self.target).with_context(|| {
            format!(
                "failed to move the restored file to {}",
                self.target.display()
            )
        })?;

        Ok(ReplacedVault {
            directory: directory.to_owned(),
            backup_copy,
            attachments: self.attachments,
        })
    }
}

impl ReplacedVault {
    /// Install attachments at their encrypted at-rest bytes after database replacement.
    /// An error leaves the restored database in place and identifies the unfinished step.
    pub fn restore_attachments(&self) -> Result<()> {
        materialize_attachments(&self.attachments, &self.directory.join("attachments"))
            .context("the vault was restored, but attachment bodies failed to materialize — run the restore again to retry")
    }

    pub fn backup_copy(&self) -> Option<&Path> {
        self.backup_copy.as_deref()
    }

    pub fn carries_attachments(&self) -> bool {
        !self.attachments.is_empty()
    }
}

fn vault_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{bundle, encrypt_bytes};

    #[test]
    fn attachment_failure_is_reported_after_replacing_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("vault.db");
        fs::write(&target, b"previous file").unwrap();
        fs::write(dir.path().join("attachments"), b"blocked path").unwrap();
        let database = b"SQLite format 3\0staged bytes";
        let payload = bundle::build(
            database,
            &[BundleEntry {
                relative_path: "attachment".to_string(),
                data: b"encrypted attachment".to_vec(),
            }],
        )
        .unwrap();
        let ciphertext = encrypt_bytes(&payload, "backup-passphrase", None).unwrap();
        let staged =
            StagedVaultRestore::prepare(&ciphertext, "backup-passphrase", &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"previous file");

        let restored = staged.replace().unwrap();
        assert!(restored.carries_attachments());
        assert_eq!(
            fs::read(restored.backup_copy().unwrap()).unwrap(),
            b"previous file"
        );
        assert_eq!(fs::read(&target).unwrap(), database);
        let error = restored.restore_attachments().unwrap_err();
        assert!(error.to_string().contains("the vault was restored"));

        let attachments = dir.path().join("attachments");
        fs::remove_file(&attachments).unwrap();
        restored.restore_attachments().unwrap();
        assert_eq!(
            fs::read(attachments.join("attachment")).unwrap(),
            b"encrypted attachment"
        );
    }
}
