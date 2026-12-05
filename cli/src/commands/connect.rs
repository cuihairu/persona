//! `persona connect …`: Connect local automation (token management + serve).
//!
//! Gating and scope decisions live in core (`persona_core::connect` plus the
//! service method family), the HTTP surface lives in a separate crate
//! (`persona_connect_server`, sharing the same router/three defense lines/
//! rate limits with the desktop). This module only orchestrates: unlock, scope
//! parameter parsing, one-time plaintext display, and foreground serve (exit on
//! Ctrl-C, no daemonization — DR-1 A2; the systemd user unit is configured by
//! the user). Master password resolution follows the service.rs convention
//! (`PERSONA_MASTER_PASSWORD` env takes priority), and serve additionally
//! supports `--passphrase-env VAR` (the explicit variable must already be set
//! and non-empty; no silent fallback).

use anyhow::{anyhow, bail, Context, Result};

use clap::{Args, Subcommand};

use colored::Colorize;

use crate::config::CliConfig;

use crate::utils::core_ext::CoreResultExt;

use crate::utils::prompt::{PromptUi, TerminalUi};

use persona_core::connect::{ConnectItemType, ConnectTokenScope, ConnectVerb};

use persona_core::storage::Database;

use persona_core::PersonaService;

#[derive(Args)]
pub struct ConnectArgs {
    #[command(subcommand)]
    command: ConnectCommand,
}

#[derive(Subcommand)]
enum ConnectCommand {
    /// Manage Connect tokens (plaintext shown only once, at creation)
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Start the Connect listener in the foreground (loopback TCP or unix socket, exits on Ctrl-C)
    Serve {
        /// Port to listen on (default 0 = assigned by the OS; TCP transport only)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Use a Unix domain socket instead (0600 file + owner uid check; may carry a
        /// path, defaulting to $XDG_RUNTIME_DIR/persona/connect.sock, falling back to
        /// ~/.persona/connect.sock when XDG_RUNTIME_DIR is unset). Mutually exclusive
        /// with --port; errors on Windows
        #[arg(long, value_name = "PATH", num_args = 0..=1)]
        unix_socket: Option<Option<std::path::PathBuf>>,
        /// Read the master password from the given environment variable (must be set and non-empty)
        #[arg(long)]
        passphrase_env: Option<String>,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Create a token: scope uses "default = all" semantics, narrowing whenever limits are given
    Create {
        /// Token label (e.g. "my CI script")
        #[arg(long)]
        label: String,
        /// Restrict readable identities (by name, repeatable; default = all identities)
        #[arg(long = "identity")]
        identities: Vec<String>,
        /// Restrict readable entry types (snake_case, repeatable; default = all authorizable types)
        #[arg(long = "type")]
        item_types: Vec<String>,
        /// Validity duration (<positive integer><s|m|h|d>, e.g. 30d / 12h / 30m; default = never expires)
        #[arg(long = "expires-in")]
        expires_in: Option<String>,
    },
    /// List tokens (including revoked; fingerprints only, the plaintext is not recoverable)
    List,
    /// Revoke a token (takes effect immediately, idempotent; accepts an id or a fingerprint)
    Revoke {
        /// Token id (UUID) or fingerprint (the hex shown in the list)
        target: String,
    },
}

pub async fn execute(args: ConnectArgs, config: &CliConfig) -> Result<()> {
    execute_with(args, config, &TerminalUi).await
}

pub(crate) async fn execute_with(
    args: ConnectArgs,
    config: &CliConfig,
    ui: &dyn PromptUi,
) -> Result<()> {
    match args.command {
        ConnectCommand::Token { command } => match command {
            TokenCommand::Create {
                label,
                identities,
                item_types,
                expires_in,
            } => {
                create_token(
                    config,
                    ui,
                    &label,
                    &identities,
                    &item_types,
                    expires_in.as_deref(),
                )
                .await
            }
            TokenCommand::List => list_tokens(config, ui).await,
            TokenCommand::Revoke { target } => revoke_token(config, ui, &target).await,
        },
        ConnectCommand::Serve {
            port,
            unix_socket,
            passphrase_env,
        } => serve(config, ui, port, unix_socket, passphrase_env.as_deref()).await,
    }
}

// -----------------------------------------------------------------------
// Unlock (serve's --passphrase-env explicit variable takes priority; token subcommands follow the convention chain)
// -----------------------------------------------------------------------

/// Open the vault + migrate + build the service and unlock (bails immediately on auth failure / not initialized).
async fn open_unlocked(
    config: &CliConfig,
    ui: &dyn PromptUi,
    passphrase_env: Option<&str>,
) -> Result<PersonaService> {
    let db = Database::from_file(config.get_database_path())
        .await
        .map_err(|e| anyhow!("Failed to open database: {}", e))?;
    db.migrate()
        .await
        .map_err(|e| anyhow!("Failed to run database migrations: {}", e))?;
    let mut service = crate::commands::service::new_service(db)
        .await
        .map_err(|e| anyhow!("Failed to create PersonaService: {}", e))?;
    if !service
        .has_users()
        .await
        .map_err(|e| anyhow!("Failed to check users: {}", e))?
    {
        bail!("Workspace not initialized. Run `persona init` first");
    }

    let password = match passphrase_env {
        Some(var) => std::env::var(var)
            .ok()
            .filter(|value| !value.trim().is_empty())
            .with_context(|| format!("--passphrase-env {var} is not set (or blank)"))?,
        None => crate::commands::service::prompt_master_password(ui)?,
    };
    match service
        .authenticate_user(&password)
        .await
        .map_err(|e| anyhow!("Failed to authenticate user: {}", e))?
    {
        persona_core::auth::authentication::AuthResult::Success => Ok(service),
        other => bail!("Authentication failed: {:?}", other),
    }
}

// -----------------------------------------------------------------------
// Tests: ScriptedUi seam + env serialization (same fixture style as travel.rs)
// -----------------------------------------------------------------------

#[cfg(test)]
mod tests;

mod serve;
mod tokens;

use serve::serve;
use tokens::{create_token, list_tokens, revoke_token};
