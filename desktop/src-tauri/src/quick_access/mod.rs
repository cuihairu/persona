//! Quick Access: an OS-level global-hotkey popup window (matrix item #22).
//!
//! Layered mechanism:
//! - **Install layer**: the global-shortcut plugin is loaded **at runtime in
//!   `setup`** ([`install_plugin`], not via `Builder::plugin`). The reason is
//!   that its `setup` creates the X11/platform hotkey manager and fails with
//!   Err — through the Builder chain that Err would make the whole app
//!   build fail (`.expect` panics directly), and "a nice-to-have global
//!   hotkey must not keep the password manager from starting". Headless
//!   Linux / no XWayland is exactly this path.
//! - **Registration layer** ([`registration`]): two independent bindings
//!   each grab their own registration — the Quick Access lookup popup
//!   (matrix item #22) and the password generator popup (leftover of #9).
//!   Only on success is `registered` set to Some. **A failed grab is never
//!   silent**: the reason goes into `last_error` and the settings page
//!   shows it as-is (taken by another app/WM, or unsupported platform, both
//!   land here). Rebinding **only unregisters its own old key** (a single
//!   `unregister`), never the other binding.
//! - **Popup layer** ([`windows`]): the `quick-access` / `generator-panel`
//!   two frameless always-on-top small windows (declared in
//!   tauri.conf.json, initially `visible: false`). The hotkey is a toggle:
//!   if shown, hide (returning focus to the previous app); if not shown,
//!   show + focus + emit that window's OPENED event so the frontend resets
//!   its state.
//!
//! Source-of-truth discipline: the **persistent truth** for bindings and
//! toggles lives in workspace settings
//! (`quick_access_enabled` / `quick_access_hotkey`, see
//! `core::models::WorkspaceSettings`). This module only holds in-process
//! runtime state ([`status`]); after a successful unlock
//! `commands::apply_quick_access` re-pushes it from the DB
//! ([`apply_from_settings`]), and rebinding goes through
//! `commands::quick_access_set` (persist first, then re-register). The
//! frontend has no say in which key gets grabbed.
//!
//! Known limits (recorded honestly, not glossed over in docs):
//! - Linux only uses X11 (global-hotkey dlopens x11-dl at runtime, does not
//!   link X libs); Wayland needs XWayland, and without it the grab fails and
//!   is reported as-is.
//! - All lookup/copy inside the popup goes through the unlocked service;
//!   invoking while locked only shows "unlock first" and brings the main
//!   window to the front (the unlock flow is not replicated inside the
//!   popup; see the THREAT_MODEL entry).

mod accelerator;
mod registration;
mod status;
mod windows;

pub use accelerator::{
    default_accelerator, default_generator_accelerator, normalize_accelerator, parse_accelerator,
};
pub use registration::{
    apply_explicit, apply_explicit_generator, apply_from_settings, install_plugin,
};
pub use status::{GeneratorStatus, OpenCredentialPayload, QuickAccessRuntime, QuickAccessStatus};
pub use windows::{
    close, close_all, close_generator, focus_main_window, open, open_credential_in_main,
    open_generator, toggle, toggle_generator,
};

/// Popup window label (must match windows[1].label in tauri.conf.json)
pub const WINDOW_LABEL: &str = "quick-access";

/// Generator popup label (must match the label of that window in tauri.conf.json)
pub const GENERATOR_WINDOW_LABEL: &str = "generator-panel";

/// Event emitted to the popup's own webview when the hotkey wakes it: the
/// frontend uses it to clear the previous query and focus the input (the
/// wake channel between windows inside one process, no polling)
pub const OPENED_EVENT: &str = "persona://quick-access-opened";

/// The generator popup's wake event (same [`OPENED_EVENT`] semantics; each
/// webview listens for its own)
pub const GENERATOR_OPENED_EVENT: &str = "persona://generator-panel-opened";

/// "Open in Persona" inside the popup -> main window: the event plus its
/// payload (the only channel across webviews; the two windows each have
/// their own JS store, so they cannot hand things off via frontend memory)
pub const OPEN_CREDENTIAL_EVENT: &str = "persona://quick-access-open-credential";

/// Main window label (tauri.conf.json windows[0].label)
pub const MAIN_WINDOW_LABEL: &str = "main";

#[cfg(test)]
mod tests;
