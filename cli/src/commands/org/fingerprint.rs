//! The enrollment fingerprint ceremony helpers (MT-CLIENT-002).
//!
//! The two-step zero-knowledge enrollment anchors trust on the invitee's
//! hosted X25519 account public key (`accounts.public_key`): the invitee
//! reads its fingerprint out-of-band and the confirming owner/admin compares
//! it before sealing the `org_key` envelope. The helpers here compute that
//! fingerprint and parse a confirmer-supplied key. **Fail closed**: when the
//! local account key is unavailable, or a pasted key is malformed, the
//! ceremony refuses — it never guesses.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use persona_core::sync::account_key::AccountKeyRepository;
use persona_core::Database;

use super::target;
use crate::config::CliConfig;

/// SHA-256 fingerprint of a 32-byte public key, grouped in 4-hex blocks for
/// out-of-band reading (e.g. `a3f1 09c2 ...`).
pub(crate) fn fingerprint(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    let hex = hex::encode(digest);
    let mut out = String::with_capacity(hex.len() + 15);
    for (i, chunk) in hex.as_bytes().chunks(4).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(std::str::from_utf8(chunk).expect("hex is ascii"));
    }
    out
}

/// Parse a confirmer-supplied account public key: 64-char hex or base64
/// STANDARD of 32 bytes. Anything else is an error — never truncated or
/// zero-padded (a wrong key would seal the envelope to an attacker).
pub(crate) fn parse_public_key(raw: &str) -> Result<[u8; 32]> {
    let raw = raw.trim();
    let bytes = if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(raw).map_err(|_| anyhow!("malformed public key (bad hex)"))?
    } else {
        B64.decode(raw.as_bytes())
            .map_err(|_| anyhow!("malformed public key (expected 64-char hex or base64)"))?
    };
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        anyhow!(
            "malformed public key: expected 32 bytes, got {}",
            bytes.len()
        )
    })
}

/// The account binding persisted in the workspace settings (`settings.account`).
/// Fail closed: without a binding there is no account to anchor an org
/// enrollment to.
pub(crate) async fn account_binding(
    db: &Database,
    config: &CliConfig,
) -> Result<persona_core::models::AccountBinding> {
    let workspace_path = config.workspace.path.to_string_lossy().to_string();
    target::load_workspace_row(db, &workspace_path)
        .await?
        .and_then(|ws| ws.settings.account)
        .ok_or_else(|| {
            anyhow!("org_no_account_binding: this vault is not bound to an account; bind one first")
        })
}

/// The local account public key (the enrollment fingerprint anchor). This is
/// **unlock-free**: `account_keys.public_key` is a public value, never the
/// private key. Fail closed: a vault without an initialized account key
/// cannot show the anchor, so the ceremony refuses.
pub(crate) async fn account_public_key(
    db: &Database,
    config: &CliConfig,
) -> Result<(String, [u8; 32])> {
    let binding = account_binding(db, config).await?;
    let row = AccountKeyRepository::new(db.clone())
        .find_by_account(&binding.account_id)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to read the account key: {e}"))?
        .ok_or_else(|| {
            anyhow!(
                "org_no_account_key: the account public key is not initialized on this device; \
                 host it before accepting (the confirmer verifies its fingerprint)"
            )
        })?;
    let public: [u8; 32] = row
        .public_key
        .try_into()
        .map_err(|_| anyhow!("org_state_corrupted: account_keys.public_key is not 32 bytes"))?;
    Ok((binding.account_id, public))
}

/// Open the vault database (`from_file` + `migrate`) for an unlock-free read.
pub(crate) async fn open_db(config: &CliConfig) -> Result<Database> {
    let db = Database::from_file(config.get_database_path())
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to open vault database: {e}"))?;
    db.migrate()
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to migrate vault database: {e}"))?;
    Ok(db)
}
