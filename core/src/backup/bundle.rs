//! Attachment-body bundle (`V1-BACKUP-003`): the v2 backup payload layout
//! that carries attachment file bodies alongside the database snapshot.
//!
//! Layout inside the PERSENC1 container (after decrypt + gunzip):
//!
//! ```text
//! "PERSBK2\n"            8-byte magic (v1 payloads start with the SQLite
//!                        header instead — restore sniffs and supports both)
//! u64 LE                 database length
//! [database length]      the raw SQLite snapshot bytes
//! u32 LE                 entry count
//! per entry:
//!   u32 LE               path length
//!   [path length]        UTF-8 path relative to the blob storage root
//!   u32 LE               body length
//!   [body length]        the body bytes exactly as stored at rest
//!                        (encrypted attachments stay ciphertext here)
//!   32 bytes             sha256 of the body bytes
//! ```
//!
//! Everything is bounds-checked on parse and every entry's hash is verified
//! before parse returns, so a corrupt body fails the restore before the
//! caller touches the live vault (`V1-BACKUP-004`). Entry paths are checked
//! against blob-root escape (`..`, absolute, empty, NUL) — a tampered backup
//! must not write outside the attachments root.

use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::path::{Component, Path};

/// v2 payload magic: a gzip'd payload starting with this carries a bundle;
/// one starting with the SQLite header is a v1 (database-only) payload.
pub const BUNDLE_MAGIC: &[u8; 8] = b"PERSBK2\n";

/// One attachment body riding the backup: `relative_path` is the blob file's
/// path relative to the attachment storage root, `data` the bytes exactly as
/// they sit at rest (the at-rest encryption state is preserved verbatim, so
/// restore needs no keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleEntry {
    pub relative_path: String,
    pub data: Vec<u8>,
}

/// A parsed v2 payload: the database snapshot plus the attachment bodies.
#[derive(Debug)]
pub struct Bundle<'a> {
    pub database: &'a [u8],
    pub entries: Vec<BundleEntry>,
}

/// True when `path` is a safe blob-relative path: relative, non-empty, no
/// NUL, and made only of normal components (no `..` escape, no `.`). Both
/// sides use it — collection skips rows that fail it, parse rejects them.
pub fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        return false;
    }
    candidate
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Build a v2 payload from the database bytes and the attachment bodies.
/// Entry hashes are computed here from the given bytes, so callers cannot
/// pin a stale digest.
pub fn build(database: &[u8], entries: &[BundleEntry]) -> Result<Vec<u8>> {
    for entry in entries {
        if !is_safe_relative_path(&entry.relative_path) {
            bail!(
                "refusing to bundle unsafe attachment path {:?}",
                entry.relative_path
            );
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(BUNDLE_MAGIC);
    push_u64(&mut out, database.len() as u64);
    out.extend_from_slice(database);
    push_u32(&mut out, entries.len() as u32);
    for entry in entries {
        push_u32(&mut out, entry.relative_path.len() as u32);
        out.extend_from_slice(entry.relative_path.as_bytes());
        push_u32(&mut out, entry.data.len() as u32);
        out.extend_from_slice(&entry.data);
        let digest: [u8; 32] = Sha256::digest(&entry.data).into();
        out.extend_from_slice(&digest);
    }
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| anyhow!("attachment bundle is truncated"))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
}

/// Parse a v2 payload: bounds-checks every field, rejects unsafe paths, and
/// verifies every entry's sha256 before returning — a corrupt or tampered
/// body is an error here, never a half-restored vault.
pub fn parse(bytes: &[u8]) -> Result<Bundle<'_>> {
    if bytes.len() < BUNDLE_MAGIC.len() || &bytes[..BUNDLE_MAGIC.len()] != BUNDLE_MAGIC {
        bail!("not an attachment bundle payload");
    }
    let mut reader = Reader {
        bytes,
        pos: BUNDLE_MAGIC.len(),
    };
    let db_len = reader.read_u64()? as usize;
    let database = reader.take(db_len)?;
    let entry_count = reader.read_u32()?;
    let mut entries = Vec::new();
    for _ in 0..entry_count {
        let path_len = reader.read_u32()? as usize;
        let path_bytes = reader.take(path_len)?;
        let relative_path = std::str::from_utf8(path_bytes)
            .map_err(|_| anyhow!("attachment bundle path is not UTF-8"))?
            .to_string();
        if !is_safe_relative_path(&relative_path) {
            bail!("attachment bundle carries unsafe path {relative_path:?}");
        }
        let data_len = reader.read_u32()? as usize;
        let data = reader.take(data_len)?.to_vec();
        let expected: [u8; 32] = reader
            .take(32)?
            .try_into()
            .expect("static 32-byte read cannot fail");
        let actual: [u8; 32] = Sha256::digest(&data).into();
        if actual != expected {
            bail!(
                "attachment body corrupt: sha256 mismatch for {relative_path:?} \
                 (the backup was damaged or tampered with)"
            );
        }
        entries.push(BundleEntry {
            relative_path,
            data,
        });
    }
    Ok(Bundle { database, entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, data: &[u8]) -> BundleEntry {
        BundleEntry {
            relative_path: path.to_string(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn build_then_parse_round_trips_database_and_bodies() {
        let db = b"SQLite format 3\0fake snapshot bytes".to_vec();
        let entries = vec![
            entry("ab/cd/body-1.bin", b"first body"),
            entry("body-2.bin", &[0u8; 1024]),
        ];
        let payload = build(&db, &entries).unwrap();
        let parsed = parse(&payload).unwrap();
        assert_eq!(parsed.database, db.as_slice());
        assert_eq!(parsed.entries, entries);
    }

    #[test]
    fn empty_entry_list_yields_a_valid_v2_payload() {
        let payload = build(b"SQLite format 3\0", &[]).unwrap();
        let parsed = parse(&payload).unwrap();
        assert_eq!(parsed.database, b"SQLite format 3\0");
        assert!(parsed.entries.is_empty());
    }

    #[test]
    fn parse_rejects_truncation_at_every_boundary() {
        let full = build(b"SQLite format 3\0db", &[entry("a.bin", b"body")]).unwrap();
        // every prefix shorter than the full payload must fail loudly
        for cut in 0..full.len() {
            assert!(
                parse(&full[..cut]).is_err(),
                "truncated payload at {} must not parse",
                cut
            );
        }
        assert!(parse(&full).is_ok());
    }

    #[test]
    fn parse_rejects_a_corrupted_body_by_hash() {
        let mut payload = build(b"SQLite format 3\0db", &[entry("a.bin", b"body")]).unwrap();
        // flip one byte inside the body region (after magic+db_len+db+counts+path)
        let last = payload.len() - 1 - 32; // last body byte, before the digest
        payload[last] ^= 0xff;
        let err = parse(&payload).unwrap_err();
        assert!(err.to_string().contains("corrupt"), "got: {err}");
    }

    #[test]
    fn parse_rejects_blob_root_escape_paths() {
        let db = b"SQLite format 3\0db".to_vec();
        for evil in ["../escape.bin", "/abs/path.bin", "", "a\0b", "./dot"] {
            let payload = build(&db, &[entry(evil, b"x")]);
            assert!(
                payload.is_err(),
                "build must refuse unsafe path {evil:?} (tampered-source guard)"
            );
        }
    }

    #[test]
    fn safe_relative_path_predicate_matches_the_threat_model() {
        assert!(is_safe_relative_path("a.bin"));
        assert!(is_safe_relative_path("cred-id/att-id/file.txt"));
        assert!(is_safe_relative_path("cred-id/att-id/chunk-0"));
        assert!(!is_safe_relative_path("../escape"));
        assert!(!is_safe_relative_path("a/../../escape"));
        assert!(!is_safe_relative_path("/absolute"));
        assert!(!is_safe_relative_path(""));
        assert!(!is_safe_relative_path("nul\0byte"));
        assert!(!is_safe_relative_path("."));
        #[cfg(windows)]
        {
            assert!(!is_safe_relative_path("C:\\evil"));
            assert!(!is_safe_relative_path("\\\\server\\share"));
        }
    }
}
