//! `persona ssh config ...` — L2 SSH config provider CLI.
//!
//! Renders `~/.ssh/config` (well, a managed `Include` snippet) from templates + this
//! machine's facts. Does NOT require a workspace/vault: it reads its own TOML sources
//! (`~/.persona/ssh-config.toml`, `~/.persona/ssh-machine.toml`), like the SSH agent's
//! policy file. See `persona_ssh_config` crate.

use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand};
use colored::*;
use persona_ssh_config as psc;
use persona_ssh_config::{FieldValue, ResolvedHost};

#[derive(Args, Debug)]
pub struct ConfigArgs {
    #[command(subcommand)]
    command: ConfigSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum ConfigSubcommand {
    /// Render the generated snippet to stdout, or write/check it.
    Render {
        /// Write to the snippet file (~/.ssh/persona.conf) instead of stdout.
        #[arg(long)]
        write: bool,
        /// Compare with the existing snippet; exit non-zero if it would change (CI-friendly).
        #[arg(long)]
        check: bool,
        /// Path to ssh-config.toml (overrides discovery).
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
        /// Path to ssh-machine.toml (overrides discovery).
        #[arg(long, value_name = "PATH")]
        machine: Option<PathBuf>,
    },
    /// Write the snippet and ensure ~/.ssh/config includes it.
    Enable {
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        machine: Option<PathBuf>,
    },
    /// List resolved hosts (HostName / User / Port / IdentityFile).
    List {
        /// Filter by host name (substring match).
        #[arg(long)]
        host: Option<String>,
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        machine: Option<PathBuf>,
    },
    /// Search hosts and field values for a keyword.
    Search {
        keyword: String,
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        machine: Option<PathBuf>,
    },
    /// Write a starter ssh-config.toml.
    Init {
        /// Output path (default ~/.persona/ssh-config.toml).
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
}

pub async fn execute(args: ConfigArgs) -> Result<()> {
    match args.command {
        ConfigSubcommand::Render {
            write,
            check,
            source,
            machine,
        } => render(write, check, source, machine),
        ConfigSubcommand::Enable { source, machine } => enable(source, machine),
        ConfigSubcommand::List {
            host,
            source,
            machine,
        } => list(host, source, machine),
        ConfigSubcommand::Search {
            keyword,
            source,
            machine,
        } => search(&keyword, source, machine),
        ConfigSubcommand::Init { out } => init(out),
    }
}

fn load_pair(
    source: Option<PathBuf>,
    machine: Option<PathBuf>,
) -> Result<(psc::SshConfigSource, psc::MachineSource)> {
    psc::load_from(source.as_deref(), machine.as_deref())
}

fn print_warnings(cfg: &psc::ResolvedConfig) {
    for w in &cfg.warnings {
        eprintln!("{} {}", "warning:".yellow().bold(), w);
    }
}

fn render(
    write: bool,
    check: bool,
    source: Option<PathBuf>,
    machine: Option<PathBuf>,
) -> Result<()> {
    let (s, m) = load_pair(source, machine)?;
    let resolved = psc::resolve_config(&s, &m)?;
    print_warnings(&resolved);
    let text = psc::render(&resolved);

    if check {
        let snip = psc::default_snippet_path()
            .ok_or_else(|| anyhow!("could not determine home directory"))?;
        let existing = std::fs::read_to_string(&snip).unwrap_or_default();
        if existing.trim_end() == text.trim_end() {
            println!("{}", "snippet is up to date".green());
            return Ok(());
        }
        eprintln!(
            "{} snippet at {} would change",
            "warning:".yellow().bold(),
            snip.display()
        );
        std::process::exit(1);
    }

    if write {
        let snip = psc::default_snippet_path()
            .ok_or_else(|| anyhow!("could not determine home directory"))?;
        psc::write_snippet(&snip, &text)?;
        println!("{} wrote {}", "✓".green().bold(), snip.display());
        return Ok(());
    }

    print!("{}", text);
    Ok(())
}

fn enable(source: Option<PathBuf>, machine: Option<PathBuf>) -> Result<()> {
    let (s, m) = load_pair(source, machine)?;
    let resolved = psc::resolve_config(&s, &m)?;
    print_warnings(&resolved);
    let text = psc::render(&resolved);

    let snip =
        psc::default_snippet_path().ok_or_else(|| anyhow!("could not determine home directory"))?;
    psc::write_snippet(&snip, &text)?;
    println!("{} wrote snippet {}", "✓".green().bold(), snip.display());

    let ssh_config = psc::default_ssh_config_path()
        .ok_or_else(|| anyhow!("could not determine home directory"))?;
    let added = psc::ensure_include(&ssh_config)
        .with_context(|| format!("failed to update {}", ssh_config.display()))?;
    println!(
        "{} {} Include line in {}",
        "✓".green().bold(),
        if added { "added" } else { "existing" },
        ssh_config.display()
    );
    Ok(())
}

fn list(
    host_filter: Option<String>,
    source: Option<PathBuf>,
    machine: Option<PathBuf>,
) -> Result<()> {
    let (s, m) = load_pair(source, machine)?;
    let resolved = psc::resolve_config(&s, &m)?;
    print_warnings(&resolved);

    let mut shown = 0usize;
    for h in &resolved.hosts {
        let names = h.names.join(",");
        if let Some(ref pat) = host_filter {
            if !names.contains(pat.as_str()) {
                continue;
            }
        }
        shown += 1;
        let hostname = field_str(h, "HostName").unwrap_or("-");
        let user = field_str(h, "User").unwrap_or("-");
        let port = field_str(h, "Port").unwrap_or("22");
        let ids = match h.fields.get("IdentityFile") {
            Some(FieldValue::List(v)) => v.join(","),
            Some(FieldValue::Scalar(s)) => s.clone(),
            None => "-".to_string(),
        };
        println!(
            "{} {}@{}:{}  [IdentityFile: {}]",
            names.cyan(),
            user,
            hostname.green(),
            port,
            ids
        );
    }
    if shown == 0 {
        println!("{}", "No hosts matched.".yellow());
    }
    Ok(())
}

fn search(keyword: &str, source: Option<PathBuf>, machine: Option<PathBuf>) -> Result<()> {
    let (s, m) = load_pair(source, machine)?;
    let resolved = psc::resolve_config(&s, &m)?;
    let kw = keyword.to_lowercase();
    let mut hits = 0usize;
    for h in &resolved.hosts {
        let names = h.names.join(" ");
        let mut matched: Vec<String> = Vec::new();
        if names.to_lowercase().contains(&kw) {
            matched.push(format!("name={}", names));
        }
        for (k, v) in &h.fields {
            let val = match v {
                FieldValue::Scalar(s) => s.clone(),
                FieldValue::List(v) => v.join(","),
            };
            if k.to_lowercase().contains(&kw) || val.to_lowercase().contains(&kw) {
                matched.push(format!("{}={}", k, val));
            }
        }
        if !matched.is_empty() {
            hits += 1;
            println!("{} {}", "#".dimmed(), names.cyan());
            for m in matched {
                println!("    {}", m);
            }
        }
    }
    if hits == 0 {
        println!("{}", "No matches.".yellow());
    }
    Ok(())
}

fn init(out: Option<PathBuf>) -> Result<()> {
    let path = match out {
        Some(p) => p,
        None => psc::default_config_path()
            .ok_or_else(|| anyhow!("could not determine home directory"))?,
    };
    if path.exists() {
        anyhow::bail!("refusing to overwrite existing {}", path.display());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(&path, STARTER).context("failed to write starter config")?;
    println!(
        "{} wrote starter config to {}",
        "✓".green().bold(),
        path.display()
    );
    println!(
        "{}",
        "Next: edit it, create ~/.persona/ssh-machine.toml, then `persona ssh config enable`."
            .dimmed()
    );
    Ok(())
}

fn field_str<'a>(h: &'a ResolvedHost, key: &str) -> Option<&'a str> {
    match h.fields.get(key) {
        Some(FieldValue::Scalar(s)) => Some(s.as_str()),
        _ => None,
    }
}

const STARTER: &str = r#"# Persona SSH config source — shared across machines (commit this).
# Render with: persona ssh config render   |   apply with: persona ssh config enable

[defaults]
ServerAliveInterval = 120
ServerAliveCountMax = 3
AddKeysToAgent = true
IdentitiesOnly = true
ControlMaster = "auto"
ControlPath = "~/.ssh/cm/%C"
ControlPersist = "10m"

[vars]
key_dir = "~/.ssh/keys"

[[templates]]
name = "linux-box"
User = "root"
Port = 22
IdentityFile = ["{{ vars.key_dir }}/id_ed25519"]

[[hosts]]
name = "dev"
HostName = "203.0.113.10"
inherits = ["linux-box"]

[[hosts]]
name = "home-pve"
HostName = "{{ hostvars.self.ip }}"
inherits = ["linux-box"]

# Per-machine file (~/.persona/ssh-machine.toml) example:
#   [hostvars.home-pve]
#   ip = "192.0.2.9"
#   [overrides.dev]
#   Port = 2222
"#;
