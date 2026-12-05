//! Accelerator strings: platform defaults, syntax validation, and display
//! normalization shared by both hotkey bindings (lookup popup and generator
//! popup).

use std::str::FromStr;

/// Platform default binding. macOS uses ⌘⇧Space (mirrors the Spotlight
/// habit and dodges the system's common ⌘Space), Win/Linux use
/// Ctrl+Shift+Space — **not** low-traffic keys like Ctrl+Alt+\: those are
/// already claimed by window managers on some distros/WMs, so the grab
/// failure rate is high, and a failure reads to users as "the feature is
/// broken".
#[cfg(target_os = "macos")]
pub const fn default_accelerator() -> &'static str {
    "Command+Shift+Space"
}

#[cfg(not(target_os = "macos"))]
pub const fn default_accelerator() -> &'static str {
    "Control+Shift+Space"
}

/// Platform default binding for the generator hotkey. macOS uses ⌘⇧G
/// (overlaps Finder's "Go to Folder"; once globally registered the generator
/// wins — rebind in settings if that bothers you), Win/Linux use
/// Ctrl+Shift+G (avoids WM high-traffic keys, and mirrors the lookup popup's
/// default so it is easy to remember)
#[cfg(target_os = "macos")]
pub const fn default_generator_accelerator() -> &'static str {
    "Command+Shift+G"
}

#[cfg(not(target_os = "macos"))]
pub const fn default_generator_accelerator() -> &'static str {
    "Control+Shift+G"
}

/// Validate and parse an accelerator string (tauri global-shortcut syntax).
/// An empty or whitespace-only string is treated as "restore the platform
/// default" by the caller; here only the syntax is judged
pub fn parse_accelerator(raw: &str) -> Result<tauri_plugin_global_shortcut::Shortcut, String> {
    tauri_plugin_global_shortcut::Shortcut::from_str(raw.trim())
        .map_err(|e| format!("invalid accelerator: {e}"))
}

/// Normalize (strip whitespace only). **Deliberately not `Shortcut`'s
/// `Display`**: it rewrites "Ctrl+Shift+Space" as "shift+control+Space"
/// (lowercase modifiers + fixed ordering); showing and echoing the original
/// text better matches "what the settings page shows is exactly what I typed"
pub fn normalize_accelerator(raw: &str) -> String {
    raw.trim().to_string()
}
