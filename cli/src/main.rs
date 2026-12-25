use anyhow::Result;
use clap::{Parser, Subcommand};
use std::ffi::OsString;
use std::path::Path;

mod commands;
mod config;
mod utils;

use config::CliConfig;
use persona_core::RedactedLoggerBuilder;

#[derive(Parser)]
#[command(name = "persona")]
#[command(about = "Master your digital identity. Switch freely with one click.")]
#[command(version = "0.1.0")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Enable verbose logging
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Configuration file path
    // `-C` instead of the usual `-c`: subcommands like `credential`/`password`
    // own `-c` themselves, and a global `-c` would collide with them
    // (clap's debug asserts reject the definition and the short flag would be
    // silently shadowed at runtime).
    #[arg(short = 'C', long, global = true)]
    config: Option<std::path::PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run an AI client using credentials from the active Persona vault
    #[cfg(feature = "automation")]
    Ai(commands::ai::AiArgs),
    /// Initialize a new persona workspace
    Init(commands::init::InitArgs),

    /// Browser extension bridge (Chrome Native Messaging host)
    #[cfg(any(feature = "browser-bridge", test))]
    Bridge(commands::bridge::BridgeArgs),

    /// Add a new identity
    Add(commands::add::AddArgs),

    /// List all identities
    List(commands::list::ListArgs),

    /// Switch to a different identity
    Switch(commands::switch::SwitchArgs),

    /// Confirm the suggested identity (alias of `switch`; audits the reason)
    Use(commands::switch::SwitchArgs),

    /// Print the shell snippet that shows the suggested identity in the prompt
    ShellHook {
        /// Target shell (bash or zsh; default: detected from $SHELL)
        shell: Option<String>,
    },

    /// Suggest the likely identity for the current context (cwd/repo/host)
    Suggest(commands::suggest::SuggestArgs),

    /// Manage context-to-identity mappings used by `suggest`
    Context(commands::context::ContextArgs),

    /// Show identity details
    Show(commands::show::ShowArgs),

    /// Remove an identity
    Remove(commands::remove::RemoveArgs),

    /// Edit an identity
    Edit(commands::edit::EditArgs),

    /// Push/list/pull/restore/delete encrypted vault backups
    Backup(commands::backup::BackupArgs),

    /// Export identities
    Export(commands::export::ExportArgs),

    /// Import identities
    Import(commands::import::ImportArgs),

    /// Migrate from a 1Password export (.1pux)
    Import1Pux(commands::import_1pux::Import1PuxArgs),

    /// Migrate from generic exports (CSV / Bitwarden JSON)
    ImportGeneric(commands::import_generic::ImportGenericArgs),

    /// Migrate database schema (e.g., Workspace v2)
    Migrate(commands::migrate::MigrateArgs),

    /// SSH key operations (developer features)
    Ssh(commands::ssh::SshArgs),

    /// E2EE credential sync (join devices, sync now, status)
    Sync(commands::sync::SyncArgs),

    /// Organization experience (list/switch/confirm memberships, collections)
    Org(commands::org::OrgArgs),

    /// Credential management (password/api key/etc.)
    Credential(commands::credential::CredentialArgs),

    /// Password generator utilities
    Password(commands::password::PasswordArgs),

    /// Interactive terminal UI
    Tui(commands::tui::TuiArgs),

    /// TOTP setup and code generation
    Totp(commands::totp::TotpArgs),

    /// Auto-lock policy management
    AutoLock(commands::auto_lock::AutoLockArgs),

    /// Crypto wallet management
    Wallet(commands::wallet::WalletArgs),

    /// Passkey (WebAuthn software authenticator) management
    Passkey(commands::passkey::PasskeyArgs),

    /// Vault health scan (weak / reused / expired / stale credentials)
    Watchtower(commands::watchtower::WatchtowerArgs),

    /// Rotate the workspace master password
    Passwd(commands::passwd::PasswdArgs),

    /// Travel mode: move marked identities off this device and back
    Travel(commands::travel::TravelArgs),

    /// Connect local automation: token management and the local HTTP listener
    #[cfg(feature = "secrets-automation")]
    Connect(commands::connect::ConnectArgs),

    /// Secrets automation: resolve refs, run commands with injected env,
    /// render K8s Secret manifests, speak the Terraform external protocol
    #[cfg(feature = "secrets-automation")]
    Secrets(commands::secrets::SecretsArgs),
}

#[tokio::main(flavor = "current_thread")]
/// Process entry point: argument parsing plus one-line dispatch into the
/// command modules (each of which is tested directly). Running the real
/// binary is covered by the integration tests, so the body is exempt from
/// coverage measurement.
async fn main() -> Result<()> {
    let args = maybe_inject_argv0_subcommand(std::env::args_os().collect());
    let cli = Cli::parse_from(args);

    // Initialize logging. Bridge host mode must keep stdout protocol-only
    // (length-prefixed NMH frames): a stray log line corrupts the frame
    // stream and the browser reports "Native host has exited".
    #[cfg(any(feature = "browser-bridge", test))]
    let bridge_mode = matches!(cli.command, Commands::Bridge(_));
    #[cfg(not(any(feature = "browser-bridge", test)))]
    let bridge_mode = false;
    init_logging(cli.verbose, bridge_mode)?;

    // Load configuration.
    //
    // Workspace commands are intentionally "local by default": they require a
    // `config.toml` in the current working directory (or an explicit `--config`)
    // so tests and automation don't accidentally operate on a user's global
    // `~/.persona` workspace.
    let requires_workspace = command_requires_workspace(&cli.command);
    let config = if requires_workspace {
        let config_path = match cli.config.as_deref() {
            Some(p) => p.to_path_buf(),
            None => std::env::current_dir()?.join("config.toml"),
        };
        if !config_path.exists() {
            anyhow::bail!(
                "Workspace not initialized in this directory. Run `persona init` first (or pass --config)."
            );
        }
        let mut cfg = CliConfig::load_file(&config_path)?;
        cfg.apply_env_overrides();
        cfg
    } else {
        CliConfig::load(cli.config.as_deref())?
    };

    // Execute command
    let totp_config_override = cli.config.clone();
    commands::service::init_event_emitter_from_env();
    // The idle auto-lock timeout takes effect from the config (0 = never; see the module-level comment in service.rs)
    commands::service::init_auto_lock_from_config(config.security.auto_lock_timeout);
    let result = match cli.command {
        Commands::Init(args) => commands::init::execute(args, &config).await,
        #[cfg(any(feature = "browser-bridge", test))]
        Commands::Bridge(args) => commands::bridge::execute(args).await,
        Commands::Add(args) => commands::add::execute(args, &config).await,
        Commands::List(args) => commands::list::execute(args, &config).await,
        Commands::Switch(args) => commands::switch::execute(args, &config).await,
        Commands::Use(args) => commands::switch::execute_use(args, &config).await,
        Commands::ShellHook { shell } => commands::shell_hook::execute(shell.as_deref()),
        Commands::Suggest(args) => commands::suggest::execute(args, &config).await,
        Commands::Context(args) => commands::context::execute(args, &config).await,
        Commands::Show(args) => commands::show::execute(args, &config).await,
        Commands::Remove(args) => commands::remove::execute(args, &config).await,
        Commands::Edit(args) => commands::edit::execute(args, &config).await,
        Commands::Export(args) => commands::export::execute(args, &config).await,
        Commands::Backup(args) => commands::backup::execute(args, &config).await,
        Commands::Import(args) => commands::import::execute(args, &config).await,
        Commands::Import1Pux(args) => commands::import_1pux::execute(args, &config).await,
        Commands::ImportGeneric(args) => commands::import_generic::execute(args, &config).await,
        Commands::Migrate(args) => commands::migrate::execute(args, &config).await,
        Commands::Ssh(args) => commands::ssh::execute(args, &config).await,
        Commands::Sync(args) => commands::sync::execute(args, &config).await,
        Commands::Org(args) => commands::org::execute(args, &config).await,
        Commands::Credential(args) => commands::credential::execute(args, &config).await,
        Commands::Password(args) => commands::password::execute(args, &config).await,
        Commands::Tui(args) => commands::tui::execute(args, &config).await,
        Commands::Totp(args) => {
            commands::totp::execute(args, &config, totp_config_override.as_deref()).await
        }
        Commands::AutoLock(args) => commands::auto_lock::handle_auto_lock(args, &config).await,
        Commands::Wallet(args) => commands::wallet::handle_wallet(args, &config).await,
        Commands::Passkey(args) => commands::passkey::handle_passkey(args, &config).await,
        Commands::Watchtower(args) => commands::watchtower::execute(args, &config).await,
        Commands::Passwd(args) => commands::passwd::execute(args, &config).await,
        Commands::Travel(args) => commands::travel::execute(args, &config).await,
        #[cfg(feature = "secrets-automation")]
        Commands::Connect(args) => commands::connect::execute(args, &config).await,
        #[cfg(feature = "secrets-automation")]
        Commands::Secrets(args) => commands::secrets::execute(args, &config).await,
        #[cfg(feature = "automation")]
        Commands::Ai(args) => commands::ai::execute(args, &config).await,
    };
    // Best-effort flush of remaining queued audit events (a no-op when not enabled)
    commands::service::shutdown_event_emitter().await;
    result
}

fn maybe_inject_argv0_subcommand(mut args: Vec<OsString>) -> Vec<OsString> {
    let Some(exe) = args
        .first()
        .and_then(|s| s.to_str())
        .and_then(|p| Path::new(p).file_stem().and_then(|s| s.to_str()))
        .map(str::to_owned)
    else {
        return args;
    };

    // Native Messaging: allow installing a copy of the binary as
    // `persona-bridge(.exe)` that defaults to `persona bridge`. Chrome on
    // Windows passes the extension origin as argv[1], so injection must not
    // be gated on the bare-argv shape; trailing args land in BridgeArgs'
    // trailing_var_arg browser_origin field.
    #[cfg(any(feature = "browser-bridge", test))]
    if exe.eq_ignore_ascii_case("persona-bridge") {
        args.insert(1, OsString::from("bridge"));
        return args;
    }

    // git invokes gpg.ssh.program with the ssh-keygen `-Y` CLI shape
    // (`-Y sign -n git -f <key> <file>`); a copy/symlink of the binary named
    // `persona-ssh-sign(.exe)` gets `ssh gpg-sign` inserted after argv[0].
    if exe.eq_ignore_ascii_case("persona-ssh-sign") {
        args.insert(1, OsString::from("gpg-sign"));
        args.insert(1, OsString::from("ssh"));
    }

    args
}

fn command_requires_workspace(cmd: &Commands) -> bool {
    #[cfg(any(feature = "browser-bridge", test))]
    if matches!(cmd, Commands::Bridge(_)) {
        return false;
    }
    if let Commands::Ssh(args) = cmd {
        return args.requires_workspace();
    }
    !matches!(
        cmd,
        Commands::Init(_)
            | Commands::Password(_)
            // suggest/context/use/shell-hook are usable in any project directory (a
            // prerequisite of shell integration): they go through
            // PERSONA_WORKSPACE_PATH / the global default workspace and do not require
            // a config.toml in cwd
            | Commands::Suggest(_)
            | Commands::Context(_)
            | Commands::Use(_)
            | Commands::ShellHook { .. }
    )
}

/// Initialize logging based on verbosity level
fn init_logging(verbose: bool, to_stderr: bool) -> Result<()> {
    let level = if verbose {
        tracing::Level::DEBUG
    } else {
        tracing::Level::INFO
    };

    let builder = RedactedLoggerBuilder::new(level).include_target(false);
    let builder = if to_stderr {
        builder.with_writer(|| Box::new(std::io::stderr()))
    } else {
        builder
    };
    builder.init()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn bridge_injection_covers_browser_origin_argv() {
        // argv[0] == "persona-bridge" -> inject the bridge subcommand.
        let injected = maybe_inject_argv0_subcommand(args(&["persona-bridge"]));
        assert_eq!(injected, args(&["persona-bridge", "bridge"]));

        // An installed copy under a bin directory resolves via file_stem.
        let injected = maybe_inject_argv0_subcommand(args(&["/usr/local/bin/persona-bridge"]));
        assert_eq!(injected, args(&["/usr/local/bin/persona-bridge", "bridge"]));

        // Matching on the executable name ignores ASCII case.
        let injected = maybe_inject_argv0_subcommand(args(&["PERSONA-BRIDGE.EXE"]));
        assert_eq!(injected, args(&["PERSONA-BRIDGE.EXE", "bridge"]));

        // Chrome Native Messaging on Windows passes the extension origin as
        // argv[1]; injection must still happen and keep the origin behind the
        // bridge subcommand (BridgeArgs trailing_var_arg absorbs it). The
        // path uses forward slashes so the case is portable across the
        // platform path semantics the test suite runs under.
        let injected = maybe_inject_argv0_subcommand(args(&[
            "C:/tools/persona-bridge.exe",
            "chrome-extension://nnemicmpigkgcijocffhifgeeofbaejn/",
        ]));
        assert_eq!(
            injected,
            args(&[
                "C:/tools/persona-bridge.exe",
                "bridge",
                "chrome-extension://nnemicmpigkgcijocffhifgeeofbaejn/",
            ])
        );

        // Explicit flags on the bridge-named copy route into the bridge
        // subcommand too.
        let injected =
            maybe_inject_argv0_subcommand(args(&["persona-bridge", "--approve-code", "123-456"]));
        assert_eq!(
            injected,
            args(&["persona-bridge", "bridge", "--approve-code", "123-456"])
        );

        // The regular binary stays untouched.
        let untouched = maybe_inject_argv0_subcommand(args(&["persona"]));
        assert_eq!(untouched, args(&["persona"]));

        let untouched = maybe_inject_argv0_subcommand(args(&["persona", "list"]));
        assert_eq!(untouched, args(&["persona", "list"]));
    }

    #[test]
    fn ssh_sign_injection_matches_the_git_calling_shape() {
        // git's calling shape: -Y sign -n git -f <key> <file> -> inject ssh gpg-sign
        let injected = maybe_inject_argv0_subcommand(args(&[
            "persona-ssh-sign",
            "-Y",
            "sign",
            "-n",
            "git",
            "-f",
            "KEY",
            "MSG",
        ]));
        assert_eq!(
            injected,
            args(&[
                "persona-ssh-sign",
                "ssh",
                "gpg-sign",
                "-Y",
                "sign",
                "-n",
                "git",
                "-f",
                "KEY",
                "MSG",
            ])
        );

        // Installed in a bin directory / Windows casing matches too
        let injected =
            maybe_inject_argv0_subcommand(args(&["/usr/local/bin/persona-ssh-sign", "-Y", "sign"]));
        assert_eq!(
            injected,
            args(&[
                "/usr/local/bin/persona-ssh-sign",
                "ssh",
                "gpg-sign",
                "-Y",
                "sign"
            ])
        );
        let injected = maybe_inject_argv0_subcommand(args(&["PERSONA-SSH-SIGN.EXE", "-Y", "sign"]));
        assert_eq!(
            injected,
            args(&["PERSONA-SSH-SIGN.EXE", "ssh", "gpg-sign", "-Y", "sign"])
        );

        // The regular persona binary and unrelated names are left untouched
        let untouched = maybe_inject_argv0_subcommand(args(&["persona", "ssh", "list"]));
        assert_eq!(untouched, args(&["persona", "ssh", "list"]));
        let untouched = maybe_inject_argv0_subcommand(args(&["persona-ssh-agent", "-h"]));
        assert_eq!(untouched, args(&["persona-ssh-agent", "-h"]));
    }

    #[test]
    fn bridge_injection_ignores_non_utf8_and_pathless_names() {
        // An argv[0] that is not valid UTF-8 cannot be matched; args pass through.
        let untouched = maybe_inject_argv0_subcommand(args(&["persona-bridgé"]));
        assert_eq!(untouched, args(&["persona-bridgé"]));

        // A name without a recognizable file stem (e.g. trailing slash on the
        // root) also passes through untouched.
        let untouched = maybe_inject_argv0_subcommand(args(&["/"]));
        assert_eq!(untouched, args(&["/"]));
    }

    #[cfg(unix)]
    #[test]
    fn bridge_injection_ignores_non_utf8_bytes() {
        use std::os::unix::ffi::OsStringExt;

        let raw = OsString::from_vec(vec![0xff, 0xfe, 0x2e]);
        let untouched = maybe_inject_argv0_subcommand(vec![raw]);
        assert_eq!(untouched.len(), 1);
    }

    #[test]
    fn workspace_commands_exclude_init_bridge_and_password() {
        // Build one instance per variant through the real clap parser so the
        // test keeps compiling when new subcommands are added.
        let cli = Cli::parse_from(args(&["persona", "init"]));
        assert!(!command_requires_workspace(&cli.command));

        let cli = Cli::parse_from(args(&["persona", "bridge"]));
        assert!(!command_requires_workspace(&cli.command));

        let cli = Cli::parse_from(args(&["persona", "password", "generate"]));
        assert!(!command_requires_workspace(&cli.command));

        // Everything else operates on an initialized workspace.
        let cli = Cli::parse_from(args(&["persona", "list"]));
        assert!(command_requires_workspace(&cli.command));

        let cli = Cli::parse_from(args(&["persona", "add", "work"]));
        assert!(command_requires_workspace(&cli.command));
    }

    #[test]
    fn cli_definition_is_well_formed() {
        // Exercises the derived clap metadata without spawning the binary.
        Cli::command().debug_assert();
    }

    #[test]
    fn init_logging_installs_subscriber_exactly_once() {
        // init() has been idempotent since b291488: when the global subscriber is
        // already taken it keeps the installed one and returns Ok (in the embedded
        // agent scenario the desktop shell installing first is the normal order).
        // Assert that repeated calls are safe, and that the install really takes
        // effect (the global default is not NoSubscriber).
        init_logging(true, false).expect("init_logging must never fail (idempotent)");
        init_logging(false, true).expect("re-install keeps the existing subscriber and stays Ok");
        tracing::dispatcher::get_default(|d| {
            assert!(!d.is::<tracing::subscriber::NoSubscriber>());
        });
    }
}
