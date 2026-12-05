//! Popup window lifecycle and the native fill-target snapshot (#12).
//!
//! The `quick-access` / `generator-panel` two frameless always-on-top small
//! windows (declared in tauri.conf.json, initially `visible: false`). The
//! hotkey is a toggle: if shown, hide (returning focus to the previous app);
//! if not shown, show + focus + emit that window's OPENED event so the
//! frontend resets its state.

use tauri::{AppHandle, Emitter, Manager};

use super::accelerator::parse_accelerator;
use super::status::OpenCredentialPayload;
use super::{
    GENERATOR_OPENED_EVENT, GENERATOR_WINDOW_LABEL, MAIN_WINDOW_LABEL, OPENED_EVENT,
    OPEN_CREDENTIAL_EVENT, WINDOW_LABEL,
};

/// Hotkey callback body: toggle the popup. Pulled into its own function so
/// the tray, commands, and the plugin callback can share it.
/// `window_label`/`opened_event` are passed as a pair (one set each for the
/// lookup and generator, same semantics)
fn toggle_window<R: tauri::Runtime>(app: &AppHandle<R>, window_label: &str, opened_event: &str) {
    let Some(window) = app.get_webview_window(window_label) else {
        return;
    };
    match window.is_visible() {
        Ok(true) => {
            let _ = window.hide();
            // Security review tightening: discard the fill target as soon as
            // the popup hides. The target snapshot is "the foreground window
            // before show"; once the popup is gone, the user's attention has
            // left that target, and keeping a stale slot would let an
            // injection outside the next hotkey cycle land on an outdated
            // fingerprint (ready state out of sync with reality; see the
            // codex 2026-11-05 review P2).
            if window_label == WINDOW_LABEL {
                clear_fill_target(app);
            }
        }
        _ => {
            // Desktop fill target capture (#12): at this moment the target
            // app still holds the foreground; snapshot before show and
            // re-verify by hwnd+title+pid at injection time. Only the lookup
            // popup captures (the generator popup consumes no injection
            // target). Failure does not block the popup — filling is a
            // value-add action of the popup, and a missing target is just
            // reported honestly.
            if window_label == WINDOW_LABEL {
                capture_fill_target(app);
            }
            let _ = window.show();
            let _ = window.set_focus();
            // Wake event: the frontend clears the query and focuses the input
            // (reusing the previous results in the popup would be confusing)
            let _ = window.emit(opened_event, ());
        }
    }
}

/// Capture the current foreground window as the fill injection target (#12).
/// Failure is silent: the injection command will report the missing/stale
/// target honestly when the time comes, so no log noise is produced here
/// (every hotkey press may legitimately have no target).
#[cfg(target_os = "windows")]
fn capture_fill_target<R: tauri::Runtime>(app: &AppHandle<R>) {
    use crate::AppState;
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let captured = crate::desktop_fill::win::capture_foreground(std::process::id());
    let mut slot = state.fill_target.lock().unwrap_or_else(|p| p.into_inner());
    *slot = captured;
}

/// Non-Windows platforms: no capture capability (`fill_supported()` = false),
/// so the target is always empty
#[cfg(not(target_os = "windows"))]
fn capture_fill_target<R: tauri::Runtime>(app: &AppHandle<R>) {
    use crate::AppState;
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let mut slot = state.fill_target.lock().unwrap_or_else(|p| p.into_inner());
    *slot = None;
}

/// Bring up the popup (used by the tray menu / settings page button; when it
/// is already shown, only focus it)
fn open_window<R: tauri::Runtime>(app: &AppHandle<R>, window_label: &str, opened_event: &str) {
    let Some(window) = app.get_webview_window(window_label) else {
        return;
    };
    let _ = window.show();
    let _ = window.set_focus();
    let _ = window.emit(opened_event, ());
}

/// Discard the lookup popup's fill injection target snapshot (reached by popup
/// hide / Esc / focus-loss cleanup alike).
/// No stale target is kept: `fill_target_status`'s ready must reflect the real
/// trustworthy state
#[cfg(target_os = "windows")]
fn clear_fill_target<R: tauri::Runtime>(app: &AppHandle<R>) {
    use crate::AppState;
    if let Some(state) = app.try_state::<AppState>() {
        let mut slot = state.fill_target.lock().unwrap_or_else(|p| p.into_inner());
        *slot = None;
    }
}

/// Non-Windows platforms: the slot is always empty, so nothing to clear (the
/// signature is aligned so call sites need no cfg branching)
#[cfg(not(target_os = "windows"))]
fn clear_fill_target<R: tauri::Runtime>(app: &AppHandle<R>) {
    use crate::AppState;
    if let Some(state) = app.try_state::<AppState>() {
        let mut slot = state.fill_target.lock().unwrap_or_else(|p| p.into_inner());
        *slot = None;
    }
}

/// Retract the popup (the frontend's Esc / focus-loss self-cleanup both go
/// through it, so `hide` is not written twice)
fn close_window<R: tauri::Runtime>(app: &AppHandle<R>, window_label: &str) {
    if let Some(window) = app.get_webview_window(window_label) {
        let _ = window.hide();
    }
    if window_label == WINDOW_LABEL {
        clear_fill_target(app);
    }
}

/// Lookup popup hotkey callback (toggle)
pub fn toggle<R: tauri::Runtime>(app: &AppHandle<R>) {
    toggle_window(app, WINDOW_LABEL, OPENED_EVENT);
}

/// Generator popup hotkey callback (toggle)
pub fn toggle_generator<R: tauri::Runtime>(app: &AppHandle<R>) {
    toggle_window(app, GENERATOR_WINDOW_LABEL, GENERATOR_OPENED_EVENT);
}

/// Bring up the lookup popup (used by the tray menu / settings page button)
pub fn open<R: tauri::Runtime>(app: &AppHandle<R>) {
    open_window(app, WINDOW_LABEL, OPENED_EVENT);
}

/// Bring up the generator popup (tray menu entry, same semantics as [`open`])
pub fn open_generator<R: tauri::Runtime>(app: &AppHandle<R>) {
    open_window(app, GENERATOR_WINDOW_LABEL, GENERATOR_OPENED_EVENT);
}

/// Retract the lookup popup
pub fn close<R: tauri::Runtime>(app: &AppHandle<R>) {
    close_window(app, WINDOW_LABEL);
}

/// Retract the generator popup. Although the generated result is not vault
/// ciphertext, the user may have just copied a password they are about to
/// use, so it likewise must not stay on screen when locked (same
/// data-exposure argument as [`close`])
pub fn close_generator<R: tauri::Runtime>(app: &AppHandle<R>) {
    close_window(app, GENERATOR_WINDOW_LABEL);
}

/// Retract both popups on lock (shared by the tray lock menu and the frontend
/// lock-screen action)
pub fn close_all<R: tauri::Runtime>(app: &AppHandle<R>) {
    close(app);
    close_generator(app);
}

/// Dispatch body of the Builder-level handler: resolve which binding
/// registered this key by checking runtime state.
/// Slots whose configured string fails to parse are skipped (should not
/// happen — a successful registration stores a valid string); if neither
/// binding matches, ignore (theoretically unreachable, defensively no panic).
pub(super) fn dispatch_shortcut<R: tauri::Runtime>(
    app: &AppHandle<R>,
    fired: &tauri_plugin_global_shortcut::Shortcut,
) {
    use crate::AppState;
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let guard = state.quick_access.lock().unwrap_or_else(|p| p.into_inner());
    let search_hit = guard
        .registered
        .as_deref()
        .and_then(|raw| parse_accelerator(raw).ok())
        .is_some_and(|s| s == *fired);
    let generator_hit = guard
        .generator_registered
        .as_deref()
        .and_then(|raw| parse_accelerator(raw).ok())
        .is_some_and(|s| s == *fired);
    drop(guard);
    if search_hit {
        toggle(app);
    }
    if generator_hit {
        toggle_generator(app);
    }
}

/// A credential selected in the popup -> switch the main window to that
/// identity and open its details.
///
/// The event is delivered with `emit_to(MAIN_WINDOW_LABEL)` targeting:
/// a broadcast would also reach the popup itself, running one round of
/// side effects for nothing. Returning false = the main window does not
/// exist (should not happen; report it to the frontend for an error prompt
/// rather than staying silent).
pub fn open_credential_in_main<R: tauri::Runtime>(
    app: &AppHandle<R>,
    identity_id: &str,
    credential_id: &str,
) -> bool {
    let Some(main) = app.get_webview_window(MAIN_WINDOW_LABEL) else {
        return false;
    };
    let payload = OpenCredentialPayload {
        identity_id: identity_id.to_string(),
        credential_id: credential_id.to_string(),
    };
    if main
        .emit_to(MAIN_WINDOW_LABEL, OPEN_CREDENTIAL_EVENT, payload)
        .is_err()
    {
        return false;
    }
    let _ = main.unminimize();
    let _ = main.show();
    let _ = main.set_focus();
    close(app);
    true
}

/// Bring the main window to the front (the popup's "locked state" exit: the
/// unlock flow is not replicated inside the popup, everything falls back to
/// the main window's unlock screen — see the known limits in the module
/// comment)
pub fn focus_main_window<R: tauri::Runtime>(app: &AppHandle<R>) -> bool {
    match app.get_webview_window(MAIN_WINDOW_LABEL) {
        Some(main) => {
            let _ = main.unminimize();
            let _ = main.show();
            let _ = main.set_focus();
            true
        }
        None => false,
    }
}
