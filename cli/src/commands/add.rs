use anyhow::{anyhow, Context, Result};

use clap::Args;

use colored::*;

use serde_json::Value;

use std::collections::HashMap;

use crate::config::CliConfig;

use crate::utils::prompt::{PromptUi, TerminalUi};

use persona_core::{Database, Identity, IdentityType};

#[derive(Args, Clone)]
pub struct AddArgs {
    /// Identity name
    name: Option<String>,

    /// Identity type (personal, work, social, etc.)
    #[arg(short, long)]
    identity_type: Option<String>,

    /// Description
    #[arg(short, long)]
    description: Option<String>,

    /// Email address
    #[arg(short, long)]
    email: Option<String>,

    /// Phone number
    #[arg(short, long)]
    phone: Option<String>,

    /// Skip interactive prompts
    #[arg(short, long)]
    yes: bool,

    /// Import from file
    #[arg(long)]
    from_file: Option<String>,

    /// Set as active identity
    #[arg(long)]
    set_active: bool,
}

pub async fn execute(args: AddArgs, config: &CliConfig) -> Result<()> {
    execute_with(args, config, &TerminalUi).await
}

pub(crate) async fn execute_with(
    args: AddArgs,
    config: &CliConfig,
    ui: &dyn PromptUi,
) -> Result<()> {
    println!("{}", "➕ Adding new identity...".cyan().bold());
    println!();

    if let Some(file_path) = args.from_file {
        return import_from_file(&file_path, config, ui).await;
    }

    let identity = if args.yes {
        create_identity_non_interactive(&args)?
    } else {
        create_identity_interactive(&args, ui)?
    };

    // Validate identity data
    validate_identity(&identity)?;

    // Save identity to database
    save_identity(&identity, config, ui).await?;

    if args.set_active {
        // The activation can fail after the identity is already persisted, so
        // the success line only prints once both halves succeeded — a partial
        // `--set-active` must never announce a complete success (EXT-1P-057).
        set_active_identity(&identity.name, config, ui).await?;
        println!();
        println!(
            "{} Identity '{}' created and set as active!",
            "✓".green().bold(),
            identity.name.bright_green().bold()
        );
    } else {
        println!();
        println!(
            "{} Identity '{}' created successfully!",
            "✓".green().bold(),
            identity.name.bright_green().bold()
        );
    }

    println!();
    println!("{}", "Next steps:".yellow().bold());
    println!(
        "  • View identity: {}",
        format!("persona show {}", identity.name).cyan()
    );
    println!(
        "  • Edit identity: {}",
        format!("persona edit {}", identity.name).cyan()
    );
    println!(
        "  • Switch to identity: {}",
        format!("persona switch {}", identity.name).cyan()
    );

    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod integration;

mod form;
mod persistence;

use form::{create_identity_interactive, create_identity_non_interactive, validate_identity};
use persistence::{import_from_file, save_identity, set_active_identity};
