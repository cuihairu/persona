//! Persona SSH Config Provider (L2).
//!
//! Renders an SSH client config (`~/.ssh/config`) from a shared template source
//! plus per-machine facts, so the same templates can be committed once and each
//! machine renders its own concrete config — eliminating cross-machine merge
//! conflicts on `~/.ssh/config`.
//!
//! Layered design (see `docs/SSH_CONFIG_DESIGN.md`):
//! - L1 Agent   — key custody + signing policy (separate crate, unchanged).
//! - L2 Config  — **this crate**: template + facts → rendered ssh config snippet.
//! - L3 Resolver — runtime ProxyCommand takeover (future).
//!
//! This crate is dependency-light: it does NOT touch the Persona vault or crypto.
//! Host connection info is treated as non-secret; keys still come from the L1 agent.

pub mod merge;
pub mod model;
pub mod render;

pub use merge::{resolve, FieldValue, ResolvedConfig, ResolvedHost};
pub use model::{HostDef, MachineSource, SshConfigSource};
pub use render::{render, BEGIN_MARKER, END_MARKER};

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Name of the generated snippet file (placed in `~/.ssh/`).
pub const SNIPPET_NAME: &str = "persona.conf";

/// Env var overriding the shared config source path.
pub const CONFIG_FILE_ENV: &str = "PERSONA_SSH_CONFIG_FILE";
/// Env var overriding the per-machine facts path.
pub const MACHINE_FILE_ENV: &str = "PERSONA_SSH_MACHINE_FILE";

// ---------------------------------------------------------------------------
// High-level render
// ---------------------------------------------------------------------------

/// Resolve and render in one step.
pub fn render_config(source: &SshConfigSource, machine: &MachineSource) -> Result<String> {
    let resolved = resolve(source, machine)?;
    Ok(render(&resolved))
}

/// Resolve and return the structured result plus any warnings (for `list`/`search`).
pub fn resolve_config(source: &SshConfigSource, machine: &MachineSource) -> Result<ResolvedConfig> {
    resolve(source, machine)
}

// ---------------------------------------------------------------------------
// Loading (env → default path, mirroring persona-ssh-agent's policy discovery)
// ---------------------------------------------------------------------------

/// Default shared source path: `~/.persona/ssh-config.toml`.
pub fn default_config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".persona").join("ssh-config.toml"))
}

/// Default per-machine facts path: `~/.persona/ssh-machine.toml`.
pub fn default_machine_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".persona").join("ssh-machine.toml"))
}

/// Load both sources using the standard discovery rules: env override (`PERSONA_SSH_CONFIG_FILE`
/// / `PERSONA_SSH_MACHINE_FILE`) if set, otherwise the default path under `~/.persona/`.
///
/// The machine file is optional; if absent the source is loaded with empty machine facts.
pub fn load() -> Result<(SshConfigSource, MachineSource)> {
    let config_path = path_or_default(CONFIG_FILE_ENV, default_config_path())?;
    let machine_path = path_or_default(MACHINE_FILE_ENV, default_machine_path())?;
    load_from(Some(&config_path), Some(&machine_path))
}

/// Load from explicit paths (None → use discovery).
pub fn load_from(
    config_path: Option<&Path>,
    machine_path: Option<&Path>,
) -> Result<(SshConfigSource, MachineSource)> {
    let config_path = match config_path {
        Some(p) => p.to_path_buf(),
        None => path_or_default(CONFIG_FILE_ENV, default_config_path())?,
    };
    let machine_path = match machine_path {
        Some(p) => p.to_path_buf(),
        None => path_or_default(MACHINE_FILE_ENV, default_machine_path())?,
    };

    let source = SshConfigSource::from_file(&config_path)?;
    let machine = MachineSource::from_file_or_default(&machine_path)?;
    Ok((source, machine))
}

fn path_or_default(env_var: &str, default: Option<PathBuf>) -> Result<PathBuf> {
    if let Ok(v) = std::env::var(env_var) {
        if !v.trim().is_empty() {
            return Ok(PathBuf::from(v));
        }
    }
    default.ok_or_else(|| anyhow::anyhow!("could not determine home directory for default path"))
}

// ---------------------------------------------------------------------------
// Output locations & snippet management
// ---------------------------------------------------------------------------

/// Path to the generated snippet: `~/.ssh/persona.conf`.
pub fn default_snippet_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh").join(SNIPPET_NAME))
}

/// Path to the user's ssh config: `~/.ssh/config`.
pub fn default_ssh_config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh").join("config"))
}

/// Overwrite the snippet file with `text`, creating parent directories as needed.
pub fn write_snippet(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create {}", parent.display()))?;
    }
    std::fs::write(path, text)
        .with_context(|| format!("Failed to write snippet {}", path.display()))?;
    Ok(())
}

/// Ensure `~/.ssh/config` (at `config_path`) includes the persona snippet near the top.
///
/// Relative `Include persona.conf` is used so it resolves against the config file's own
/// directory (portable across machines). Returns `true` if a line was added, `false` if it
/// was already present. The line is inserted at the very top so persona's blocks are seen
/// first (OpenSSH first-value-wins).
pub fn ensure_include(config_path: &Path) -> Result<bool> {
    let existing = match std::fs::read_to_string(config_path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(error).with_context(|| format!("Failed to read {}", config_path.display()))
        }
    };

    // Already included?
    if existing.lines().any(is_persona_include) {
        return Ok(false);
    }

    let mut new_content = String::from("Include persona.conf\n");
    new_content.push_str(&existing);

    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create {}", parent.display()))?;
    }
    std::fs::write(config_path, new_content)
        .with_context(|| format!("Failed to update {}", config_path.display()))?;
    Ok(true)
}

/// True if a config line is an `Include` of the persona snippet.
fn is_persona_include(line: &str) -> bool {
    let trimmed = line.trim();
    let mut parts = trimmed.split_whitespace();
    matches!(parts.next(), Some(kw) if kw.eq_ignore_ascii_case("Include"))
        && parts
            .next()
            .map(|p| Path::new(p).file_name() == Some(std::ffi::OsStr::new(SNIPPET_NAME)))
            .unwrap_or(false)
}
