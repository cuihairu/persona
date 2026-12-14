use anyhow::Result;
use clap::{Args, Subcommand};

use crate::{config::CliConfig, utils::prompt::TerminalUi};

#[derive(Args)]
pub struct AiArgs {
    #[command(subcommand)]
    command: AiCommand,
}

#[derive(Subcommand)]
enum AiCommand {
    /// Start an AI client with API credentials resolved from the selected identity.
    /// Values exist only in the child process environment.
    Run {
        /// NAME=IDENTITY/ITEM/FIELD environment bindings (repeatable).
        #[arg(long = "env", required = true)]
        env: Vec<String>,
        /// The client and arguments after `--`.
        #[arg(last = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },
}

pub async fn execute(args: AiArgs, config: &CliConfig) -> Result<()> {
    match args.command {
        AiCommand::Run { env, command } => {
            crate::commands::secrets::run_ai_command(
                config,
                &TerminalUi,
                &env,
                &command,
            )
            .await
        }
    }
}
