//! Hotkey registration: plugin install, the OS grab engine, and pushing
//! bindings down from settings.
//!
//! Registration discipline: two independent bindings each grab their own
//! registration — the Quick Access lookup popup (matrix item #22) and the
//! password generator popup (leftover of #9). Only on success is the
//! binding's slot set to Some. **A failed grab is never silent**: the reason
//! goes into `last_error` and the settings page shows it as-is (taken by
//! another app/WM, or unsupported platform, both land here). Rebinding
//! **only unregisters its own old key** (a single `unregister`), never the
//! other binding.

use std::sync::Mutex;

use tauri::{AppHandle, Manager};
use tauri_plugin_global_shortcut::{GlobalShortcut, ShortcutState};

use persona_core::models::WorkspaceSettings;

use super::accelerator::{
    default_accelerator, default_generator_accelerator, normalize_accelerator, parse_accelerator,
};
use super::status::{GeneratorStatus, QuickAccessRuntime, QuickAccessStatus};
use super::windows::dispatch_shortcut;
use super::{GENERATOR_WINDOW_LABEL, WINDOW_LABEL};

/// Failure reason when the popup does not exist (the hotkey's target is gone,
/// so grabbing registration is meaningless)
const ERR_WINDOW_MISSING: &str = "quick-access window is not available";

/// Install the global-shortcut plugin (called from `setup`; idempotent).
///
/// Loaded at runtime rather than via `Builder::plugin`: inside the plugin
/// setup, `GlobalHotKeyManager::new()` returns Err on headless Linux /
/// Wayland without XWayland, and through the Builder chain that Err makes
/// `build()` fail with a `.expect` panic — an unusable global hotkey must
/// not keep the whole password manager from starting. The failure reason is
/// stored in runtime state so the settings page can display it as-is.
///
/// **Must attach `with_handler`** (root cause of the 2026-09-28 "hotkey does
/// nothing" fix): the plugin's event dispatch has only two paths — the
/// per-shortcut handler stored by `register()` (always None on the Rust
/// side's `register`) and the Builder-level handler. Previously both paths
/// were None: the OS grab succeeded (no conflict error) and `registered`
/// was also set to Some, but key events were dispatched to an empty handler
/// and nothing happened. Attaching at the Builder level covers any
/// accelerator registered by this app (both the lookup and generator
/// bindings); it fires only on the `Pressed` edge — global-hotkey reports
/// both Pressed and Released, and without filtering it would show then
/// immediately hide. Which binding was pressed is resolved by looking the
/// registered string up in runtime state ([`dispatch_shortcut`]): when two
/// bindings grab the same accelerator, at most one can actually register
/// successfully (the second register must hit an OS conflict), so there is
/// no double trigger.
pub fn install_plugin<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<(), String> {
    if app.try_state::<GlobalShortcut<R>>().is_some() {
        return Ok(());
    }
    app.plugin(
        tauri_plugin_global_shortcut::Builder::new()
            .with_handler(|app, shortcut, event| {
                if event.state == ShortcutState::Pressed {
                    dispatch_shortcut(app, shortcut);
                }
            })
            .build(),
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// The outcome of one grab attempt
enum Registration {
    /// Grab succeeded; what is stored is the **configured string** (not the
    /// `Display`-normalized string)
    Registered(String),
    /// Toggle off: release this binding's old key proactively (leaving the
    /// other binding alone)
    Disabled,
    /// Did not get the grab; the reason is passed to the settings page as-is
    Failed(String),
}

/// Locate the slot pair for this binding in runtime state by window label
/// (generator and lookup each own a field pair)
fn slots_for<'a>(
    guard: &'a mut QuickAccessRuntime,
    window_label: &str,
) -> (&'a mut Option<String>, &'a mut Option<String>) {
    if window_label == GENERATOR_WINDOW_LABEL {
        (
            &mut guard.generator_registered,
            &mut guard.generator_last_error,
        )
    } else {
        (&mut guard.registered, &mut guard.last_error)
    }
}

/// Sync the OS grab state and return the outcome (does not touch runtime
/// state; the caller persists uniformly — avoiding a half-committed state
/// from "changed state first, grab failed after"). `previous` is the
/// accelerator string this binding currently has registered: on rebind/off,
/// **only that one old key is unregistered** — `unregister_all` would also
/// kill the other binding's key, so a global clear is no longer possible
/// once the two bindings coexist.
fn compute_registration<R: tauri::Runtime>(
    app: &AppHandle<R>,
    window_label: &str,
    accelerator: Option<&str>,
    previous: Option<String>,
) -> Registration {
    // The off check comes first: off = the user explicitly does not want the
    // hotkey, **not a failure** — a missing popup, headless, or other
    // environment problems must not record an error reason against an
    // already-off toggle (the settings page would misrender "off" as "not in
    // effect (reason)"). When the plugin is available, unregister only this
    // binding's old key; when it is not (mock / not installed), nothing was
    // ever registered, so no cleanup is needed.
    let Some(raw) = accelerator else {
        if let (Some(plugin), Some(prev)) =
            (app.try_state::<GlobalShortcut<R>>(), previous.as_deref())
        {
            if let Ok(old) = parse_accelerator(prev) {
                let _ = plugin.unregister(old);
            }
        }
        return Registration::Disabled;
    };
    // The hotkey's only job is to summon the popup: if there is no popup
    // (integration tests' mock context has no window), there is nothing to
    // bind and we short-circuit. This also sidesteps a test hazard — the
    // mock runtime's run_on_main_thread only queues without executing, so
    // the blocking recv inside the plugin's register would hang the test.
    if app.get_webview_window(window_label).is_none() {
        return Registration::Failed(ERR_WINDOW_MISSING.to_string());
    }
    // Plugin install failed (headless / platform unsupported): report as-is, no panic
    let Some(plugin) = app.try_state::<GlobalShortcut<R>>() else {
        return Registration::Failed(
            "global shortcut support is unavailable on this session".to_string(),
        );
    };
    // Release this binding's old key first: on rebind the old key must yield
    // before the new one, or both would respond at once. Only our own — the
    // other binding's key is not this function's concern
    if let Some(prev) = previous.as_deref() {
        if let Ok(old) = parse_accelerator(prev) {
            let _ = plugin.unregister(old);
        }
    }

    let shortcut = match parse_accelerator(raw) {
        Ok(shortcut) => shortcut,
        Err(err) => return Registration::Failed(err),
    };
    match plugin.register(shortcut) {
        Ok(()) => Registration::Registered(normalize_accelerator(raw)),
        Err(err) => Registration::Failed(err.to_string()),
    }
}

/// Write the grab result back into runtime state (side chosen by `window_label`)
fn store_registration(
    runtime: &Mutex<QuickAccessRuntime>,
    window_label: &str,
    outcome: Registration,
) {
    let mut guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    let (registered, last_error) = slots_for(&mut guard, window_label);
    match outcome {
        Registration::Registered(accelerator) => {
            *registered = Some(accelerator);
            *last_error = None;
        }
        Registration::Disabled => {
            *registered = None;
            *last_error = None;
        }
        Registration::Failed(reason) => {
            tracing::warn!("hotkey registration failed for {window_label}: {reason}");
            *registered = None;
            *last_error = Some(reason);
        }
    }
}

/// Read the accelerator string this binding currently has registered (the
/// `previous` of `compute_registration`)
fn current_registration(runtime: &Mutex<QuickAccessRuntime>, window_label: &str) -> Option<String> {
    let mut guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    slots_for(&mut guard, window_label).0.clone()
}

/// Push down one binding's "toggle + accelerator string" (shared by lookup and
/// generator, distinguished by window label)
fn apply_binding<R: tauri::Runtime>(
    app: &AppHandle<R>,
    runtime: &Mutex<QuickAccessRuntime>,
    window_label: &str,
    enabled: bool,
    accelerator: Option<&str>,
    fallback_default: &str,
) {
    let effective = enabled.then(|| {
        accelerator
            .map(|s| s.to_string())
            .unwrap_or_else(|| fallback_default.to_string())
    });
    let previous = current_registration(runtime, window_label);
    let outcome = compute_registration(app, window_label, effective.as_deref(), previous);
    store_registration(runtime, window_label, outcome);
}

/// Push down both bindings from workspace settings (called after a successful
/// unlock; toggle off = unregister that binding's own old key).
///
/// The DB is the source of truth, so there is no "is it already consistent"
/// short-circuit here — every unlock replays it all, costing at most two
/// unregister + two register calls, and the payoff is that any end's rebind
/// (including a CLI edit of settings JSON) converges on the next unlock.
pub fn apply_from_settings<R: tauri::Runtime>(
    app: &AppHandle<R>,
    runtime: &Mutex<QuickAccessRuntime>,
    settings: &WorkspaceSettings,
) {
    apply_binding(
        app,
        runtime,
        WINDOW_LABEL,
        settings.quick_access_enabled,
        settings.quick_access_hotkey.as_deref(),
        default_accelerator(),
    );
    apply_binding(
        app,
        runtime,
        GENERATOR_WINDOW_LABEL,
        settings.generator_panel_enabled,
        settings.generator_panel_hotkey.as_deref(),
        default_generator_accelerator(),
    );
}

/// Explicitly push down the lookup binding (called after the settings page
/// changes the toggle/binding; same registration logic as
/// [`apply_from_settings`], except the accelerator string is given by the
/// caller rather than read from the DB)
pub fn apply_explicit<R: tauri::Runtime>(
    app: &AppHandle<R>,
    runtime: &Mutex<QuickAccessRuntime>,
    enabled: bool,
    accelerator: Option<&str>,
) -> QuickAccessStatus {
    apply_binding(
        app,
        runtime,
        WINDOW_LABEL,
        enabled,
        accelerator,
        default_accelerator(),
    );

    let guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    QuickAccessStatus {
        enabled,
        configured_accelerator: if enabled {
            accelerator
                .map(|s| s.to_string())
                .unwrap_or_else(|| default_accelerator().to_string())
        } else {
            Default::default()
        },
        registered_accelerator: guard.registered.clone(),
        error: guard
            .last_error
            .clone()
            .or_else(|| guard.install_error.clone()),
    }
}

/// Explicitly push down the generator binding (same semantics as
/// [`apply_explicit`], window and slots are independent)
pub fn apply_explicit_generator<R: tauri::Runtime>(
    app: &AppHandle<R>,
    runtime: &Mutex<QuickAccessRuntime>,
    enabled: bool,
    accelerator: Option<&str>,
) -> GeneratorStatus {
    apply_binding(
        app,
        runtime,
        GENERATOR_WINDOW_LABEL,
        enabled,
        accelerator,
        default_generator_accelerator(),
    );

    let guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    GeneratorStatus {
        enabled,
        configured_accelerator: if enabled {
            accelerator
                .map(|s| s.to_string())
                .unwrap_or_else(|| default_generator_accelerator().to_string())
        } else {
            Default::default()
        },
        registered_accelerator: guard.generator_registered.clone(),
        error: guard
            .generator_last_error
            .clone()
            .or_else(|| guard.install_error.clone()),
    }
}
