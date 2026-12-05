//! Runtime state and the serializable status faces (settings-page DTOs).
//!
//! The **persistent truth** for bindings and toggles lives in workspace
//! settings (`quick_access_enabled` / `quick_access_hotkey`, see
//! `core::models::WorkspaceSettings`); this module only holds in-process
//! runtime state and collapses it into the command response shapes.

use serde::{Deserialize, Serialize};

use persona_core::models::WorkspaceSettings;

use super::accelerator::{default_accelerator, default_generator_accelerator};

/// Payload of [`super::OPEN_CREDENTIAL_EVENT`] (snake_case: same convention
/// as the repo's existing DTOs, matching the frontend `types/index.ts`
/// `QuickAccessOpenCredential` field for field)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenCredentialPayload {
    pub identity_id: String,
    pub credential_id: String,
}

/// In-process runtime state (held by `AppState`). `registered` is not
/// necessarily in sync with `quick_access_hotkey` in the DB — on a failed
/// grab the former is None while the latter is kept, and the settings page
/// shows "bound to X, but not actually in effect (reason)" from that
#[derive(Debug, Default)]
pub struct QuickAccessRuntime {
    /// The accelerator currently actually registered (None = not registered:
    /// disabled, grab failed, or never pushed down)
    pub registered: Option<String>,
    /// Verbatim text of the most recent grab failure (shown on the settings
    /// page; cleared on success/disable)
    pub last_error: Option<String>,
    /// Grab result for the generator hotkey (same semantics as `registered`,
    /// an independent slot that does not affect the other)
    pub generator_registered: Option<String>,
    /// Verbatim text of the most recent generator hotkey grab failure (same
    /// semantics as `last_error`)
    pub generator_last_error: Option<String>,
    /// Plugin install failure reason (headless session / unsupported
    /// platform). Recorded separately from `last_error`: one means "global
    /// hotkeys simply cannot start on this machine", the other "the key is
    /// already taken". An install failure affects both bindings equally
    /// (same plugin instance)
    pub install_error: Option<String>,
}

impl QuickAccessRuntime {
    /// Collapse into the serializable status face returned by the
    /// `quick_access_status` command
    pub fn snapshot(&self, settings: &WorkspaceSettings) -> QuickAccessStatus {
        let enabled = settings.quick_access_enabled;
        let configured = settings
            .quick_access_hotkey
            .clone()
            .unwrap_or_else(|| default_accelerator().to_string());
        QuickAccessStatus {
            enabled,
            // The binding shown on the settings page (DB truth; the platform
            // default when unset)
            configured_accelerator: configured,
            // The binding actually in effect (Some only on a successful grab)
            registered_accelerator: self.registered.clone(),
            // One failure reason is enough for the UI: this grab's failure
            // takes priority over an install failure
            error: self
                .last_error
                .clone()
                .or_else(|| self.install_error.clone()),
        }
    }
}

/// Return shape of `generator_status` (isomorphic with
/// [`QuickAccessStatus`], fields snake_case: matching the frontend
/// `GeneratorStatus` field for field)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratorStatus {
    /// User toggle (DB truth)
    pub enabled: bool,
    /// The binding shown on the settings page
    pub configured_accelerator: String,
    /// The binding actually registered (None = not in effect)
    pub registered_accelerator: Option<String>,
    /// Why it is not in effect (grab failure or plugin install failure)
    pub error: Option<String>,
}

impl GeneratorStatus {
    /// Collapse runtime state + settings (isomorphic with
    /// [`QuickAccessRuntime::snapshot`])
    pub fn snapshot(runtime: &QuickAccessRuntime, settings: &WorkspaceSettings) -> Self {
        let enabled = settings.generator_panel_enabled;
        let configured = settings
            .generator_panel_hotkey
            .clone()
            .unwrap_or_else(|| default_generator_accelerator().to_string());
        GeneratorStatus {
            enabled,
            configured_accelerator: configured,
            registered_accelerator: runtime.generator_registered.clone(),
            error: runtime
                .generator_last_error
                .clone()
                .or_else(|| runtime.install_error.clone()),
        }
    }
}

/// Return shape of `quick_access_status` (snake_case: the command response
/// face follows the repo's existing DTO convention, matching the frontend
/// `QuickAccessStatus` field for field)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickAccessStatus {
    /// User toggle (DB truth)
    pub enabled: bool,
    /// The binding shown on the settings page
    pub configured_accelerator: String,
    /// The binding actually registered (None = not in effect)
    pub registered_accelerator: Option<String>,
    /// Why it is not in effect (grab failure or plugin install failure)
    pub error: Option<String>,
}
