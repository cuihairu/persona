//! TOML schema for the SSH config source.
//!
//! Two files:
//! - `ssh-config.toml`  → [`SshConfigSource`]: shared `defaults`, `vars`, `templates`, `hosts`.
//! - `ssh-machine.toml` → [`MachineSource`]: this machine's facts (`machine`, `vars`,
//!   `hostvars`, per-host `overrides`).
//!
//! SSH keyword fields (HostName/Port/User/IdentityFile/...) are stored open-ended as
//! `toml::Value` and normalized into typed scalars/lists in [`crate::merge`]. This keeps
//! the schema complete without enumerating every OpenSSH keyword.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

/// Shared, committable SSH config source.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct SshConfigSource {
    /// Global fields rendered under `Host *`.
    #[serde(default)]
    pub defaults: BTreeMap<String, toml::Value>,

    /// Global variables (e.g. `key_dir`); overridable per-machine.
    #[serde(default)]
    pub vars: BTreeMap<String, toml::Value>,

    /// Inheritable templates. A template cannot be connected to directly.
    #[serde(default)]
    pub templates: Vec<HostDef>,

    /// Host definitions, rendered in declaration order.
    #[serde(default)]
    pub hosts: Vec<HostDef>,
}

/// Per-machine facts and overrides. Typically not shared, or kept on a separate branch.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct MachineSource {
    /// Machine facts (`id`, `os`, `hostname`, `has_cloudflared`, ...). Coerced to string
    /// when substituted via `{{ machine.<key> }}`.
    #[serde(default)]
    pub machine: BTreeMap<String, toml::Value>,

    /// Per-machine variable overrides (merged on top of [`SshConfigSource::vars`]).
    #[serde(default)]
    pub vars: BTreeMap<String, toml::Value>,

    /// Per-host facts from this machine's viewpoint, e.g. `[hostvars.home-pve] ip = "..."`.
    #[serde(default)]
    pub hostvars: BTreeMap<String, BTreeMap<String, toml::Value>>,

    /// Per-host SSH keyword overrides (highest precedence), e.g. `[overrides.home-pve] Port = 2222`.
    #[serde(default)]
    pub overrides: BTreeMap<String, BTreeMap<String, toml::Value>>,
}

/// A template or host definition.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct HostDef {
    /// Host alias(es); rendered as `Host <name>` (plus any [`aliases`]).
    ///
    /// For templates this is the template's lookup name.
    pub name: String,

    /// Additional names sharing the same resolved block (`Host dev dev-alias`).
    #[serde(default)]
    pub aliases: Vec<String>,

    /// Template names to inherit; later entries win over earlier ones, and the host's own
    /// fields win over all inherited.
    #[serde(default)]
    pub inherits: Vec<String>,

    /// Gateway chain, e.g. `["direct", "home-jump"]`. L2 only honors the first element
    /// (`direct` → no ProxyJump; a named host → single-hop `ProxyJump`). Runtime fallback
    /// and multi-hop chains are L3.
    #[serde(default)]
    pub gateways: Vec<String>,

    /// Optional shell command to resolve the hostname dynamically. Recorded but NOT
    /// executed in L2 (L3 territory); presence is flagged so it can be surfaced.
    #[serde(default)]
    pub resolve_command: Option<String>,

    /// Open-ended SSH keyword fields (HostName, Port, User, IdentityFile, ...).
    /// Keys are the literal OpenSSH keywords.
    #[serde(flatten)]
    pub fields: BTreeMap<String, toml::Value>,
}

impl SshConfigSource {
    /// Parse from a TOML string.
    pub fn from_toml_str(s: &str) -> Result<Self> {
        toml::from_str(s).context("Failed to parse ssh-config.toml")
    }

    /// Load from a file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read ssh-config: {}", path.display()))?;
        Self::from_toml_str(&content)
    }
}

impl MachineSource {
    /// Parse from a TOML string.
    pub fn from_toml_str(s: &str) -> Result<Self> {
        toml::from_str(s).context("Failed to parse ssh-machine.toml")
    }

    /// Load from a file. Returns `Default` if the file is absent (machine facts are optional).
    pub fn from_file_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read ssh-machine: {}", path.display()))?;
        Self::from_toml_str(&content)
    }
}
