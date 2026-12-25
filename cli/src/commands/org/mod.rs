//! `persona org …`: the organization experience surface (MT-CLIENT-002).
//!
//! - `org list` — the orgs the account belongs to: name, kind, my role, key
//!   state, active marker. **Unlock-free** (like `sync status`): the token
//!   comes from the keyring and the active marker from the workspace settings.
//! - `org collections <org-id>` — my collections with their effective
//!   permission (`read_only` / `hide_passwords` / `manage`). Read-only by
//!   design: grants are never written from this surface.
//! - `org members <org-id>` — the member roster with enrollment state
//!   (public key hosted / envelope sealed), for the out-of-band ceremony.
//! - `org switch <org-id|personal>` — set the active vault target, persisted
//!   in the workspace settings (like the identity switch state); a later
//!   `persona sync now` targets the same vault via `X-Persona-Vault`.
//! - `org confirm <org-id>` — the invitee's fingerprint ceremony +
//!   `POST members/accept` (two-step enrollment, step 2a).
//! - `org confirm-member <org-id>` — the owner/admin envelope seal +
//!   `PUT members/{id}/confirm` (step 2b).
//!
//! Every write path refuses on a wrong org id, a stale token, an
//! unverifiable fingerprint, or a membership state that does not allow the
//! step — never a silent fallback to the personal vault.

pub mod confirm;
pub mod connect;
pub mod fingerprint;
pub mod read;
pub mod switch;
pub mod target;

use anyhow::Result;
use clap::{Args, Subcommand};

use crate::config::CliConfig;
use crate::utils::prompt::{PromptUi, TerminalUi};

#[derive(Args)]
pub struct OrgArgs {
    #[command(subcommand)]
    command: OrgCommand,
}

#[derive(Subcommand)]
enum OrgCommand {
    /// List the organizations the account belongs to
    List,
    /// Show my collections in an organization with their permission level
    Collections {
        /// Organization id (from `org list`)
        org_id: String,
    },
    /// Show the member roster and enrollment state of an organization
    Members {
        /// Organization id (from `org list`)
        org_id: String,
    },
    /// Set the active vault target for sync and future reads (`personal` or an org id)
    Switch {
        /// `personal` or an organization id (from `org list`)
        target: String,
        /// Switch without the confirmation prompt
        #[arg(short, long)]
        force: bool,
    },
    /// Confirm (accept) an organization invitation after the fingerprint ceremony
    Confirm {
        /// Organization id (from `org list`)
        org_id: String,
        /// Answer yes to the confirmation prompt (non-interactive use)
        #[arg(long)]
        yes: bool,
    },
    /// (owner/admin) Seal the org vault key for an accepted member and confirm them
    ConfirmMember {
        /// Organization id (from `org list`)
        org_id: String,
        /// The member's account id (from `org members`)
        #[arg(long)]
        member: String,
        /// The member's account public key (64-char hex or base64), verified out-of-band
        #[arg(long)]
        public_key: String,
        /// Answer yes to the confirmation prompt (non-interactive use)
        #[arg(long)]
        yes: bool,
    },
}

pub async fn execute(args: OrgArgs, config: &CliConfig) -> Result<()> {
    execute_with(args, config, &TerminalUi).await
}

pub(crate) async fn execute_with(
    args: OrgArgs,
    config: &CliConfig,
    ui: &dyn PromptUi,
) -> Result<()> {
    match args.command {
        OrgCommand::List => read::list(config).await,
        OrgCommand::Collections { org_id } => read::collections(config, &org_id).await,
        OrgCommand::Members { org_id } => read::members(config, &org_id).await,
        OrgCommand::Switch { target, force } => switch::switch(config, &target, force, ui).await,
        OrgCommand::Confirm { org_id, yes } => confirm::confirm(config, &org_id, yes, ui).await,
        OrgCommand::ConfirmMember {
            org_id,
            member,
            public_key,
            yes,
        } => confirm::confirm_member(config, &org_id, &member, &public_key, yes, ui).await,
    }
}

#[cfg(test)]
mod tests;
