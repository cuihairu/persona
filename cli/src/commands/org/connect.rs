//! Token + server-url assembly for `persona org` (**unlock-free**, like the
//! sync device commands).
//!
//! The server org API surface (`require_org_bearer`) only admits account-bound
//! tokens (an SRP device token whose device is authorized for the account, or
//! an account session token); a static sync token carries no account identity
//! and gets a uniform 401. Resolution therefore prefers the account token
//! (`persona-account`) and falls back to the sync token (`persona-sync`) only
//! when the account entry is absent. A stale or wrong token surfaces as a
//! server 401 — it is reported, never silently retried with a weaker
//! credential (a stale token must refuse, not fall back).

use anyhow::{anyhow, Result};
use persona_core::multi_vault::OrgApiClient;

use crate::commands::sync::keyring;
use crate::config::CliConfig;

/// Keyring service for the account-domain bearer — the same name and entry key
/// (vault db_path) as the desktop `token_store::ACCOUNT_SERVICE` and the CLI
/// bridge account module, so a login from any surface is visible here.
pub const KEYRING_SERVICE_ACCOUNT: &str = "persona-account";

/// Everything an org command needs to reach the server.
pub(crate) struct OrgConnection {
    pub server_url: String,
    pub token: String,
}

pub(crate) fn db_key(config: &CliConfig) -> String {
    config.get_database_path().to_string_lossy().to_string()
}

/// Resolve `(server_url, token)` without unlocking the vault. Fails closed
/// with `org_not_authenticated` when neither token exists.
pub(crate) async fn resolve_org_connection(config: &CliConfig) -> Result<OrgConnection> {
    let server_url = keyring::read_sync_server_url(&config.get_database_path()).await?;
    let db_key = db_key(config);
    let token = resolve_token(|service| keyring::read_entry(service, &db_key))?;
    Ok(OrgConnection { server_url, token })
}

/// The org token resolution (pure for tests): the account token wins; the sync
/// token is the fallback; a blank value counts as missing. Missing both is an
/// explicit error, never an anonymous request.
pub(crate) fn resolve_token(read: impl Fn(&str) -> Result<Option<String>>) -> Result<String> {
    if let Some(token) = read(KEYRING_SERVICE_ACCOUNT)?.filter(|t| !t.trim().is_empty()) {
        return Ok(token);
    }
    read(keyring::KEYRING_SERVICE_SYNC_TOKEN)?
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| {
            anyhow!(
                "org_not_authenticated: sign in to an account first (no account or sync token in the keyring)"
            )
        })
}

pub(crate) fn client_for(conn: &OrgConnection) -> Result<OrgApiClient> {
    OrgApiClient::new(&conn.server_url, &conn.token)
        .map_err(|e| anyhow!("org_api_unavailable: {e}"))
}

/// Classify a core org-api error for the CLI user: an HTTP 401/403 from the
/// server means the credential is stale or wrong — say so explicitly instead
/// of forwarding a bare network error (a stale token must refuse, visibly).
pub(crate) fn http_error(e: anyhow::Error) -> anyhow::Error {
    let msg = e.to_string();
    if msg.contains("HTTP 401") {
        anyhow!(
            "org_not_authenticated: the stored credential was rejected (HTTP 401); sign in again"
        )
    } else if msg.contains("HTTP 403") {
        anyhow!("org_forbidden: {msg}")
    } else if msg.contains("HTTP 404") {
        anyhow!("org_not_found: {msg}")
    } else {
        anyhow!(msg)
    }
}
