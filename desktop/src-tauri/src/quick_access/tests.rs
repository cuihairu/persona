//! Inline unit tests for the quick_access module (LAY-085: extracted from
//! the former single-file module unchanged).
//!
//! The grab path (compute_registration / apply_*) needs an AppHandle; its "no
//! popup -> definite failure" branch is covered by the quick_access_* cases
//! in command_layer_tests (where mock_app is the established convention).
//! **Do not** build a mock app in this module's unit tests: the mock
//! runtime of `tauri::test::mock_app()` poisons the process's tokio socket
//! IO probing, and sqlx cases running concurrently in the same process
//! would randomly hit disk I/O errors (see the lib.rs module comment and
//! the sqlite_works_after_mock_app_creation probe).

use persona_core::models::WorkspaceSettings;

use super::*;

#[test]
fn default_accelerator_parses() {
    assert!(
        parse_accelerator(default_accelerator()).is_ok(),
        "默认绑定必须是合法加速键串"
    );
}

#[test]
fn parse_rejects_garbage() {
    assert!(parse_accelerator("").is_err());
    assert!(parse_accelerator("Ctrl+").is_err());
    assert!(parse_accelerator("NotAKey").is_err());
}

#[test]
fn normalize_trims_only() {
    // Does not rewrite case/order (deliberately different from Shortcut::Display normalization)
    assert_eq!(
        normalize_accelerator("  Ctrl+Shift+Space  "),
        "Ctrl+Shift+Space"
    );
}

#[test]
fn snapshot_maps_settings_to_status() {
    let runtime = QuickAccessRuntime {
        registered: Some("Ctrl+Shift+Space".to_string()),
        last_error: None,
        ..QuickAccessRuntime::default()
    };
    // Enabled state (the default has since been switched off, 2026-09-28): no
    // custom binding -> configured falls back to the platform default
    let settings = WorkspaceSettings {
        quick_access_enabled: true,
        ..WorkspaceSettings::default()
    };
    let status = runtime.snapshot(&settings);
    assert!(status.enabled);
    assert_eq!(status.configured_accelerator, default_accelerator());
    assert_eq!(
        status.registered_accelerator.as_deref(),
        Some("Ctrl+Shift+Space")
    );
    assert!(status.error.is_none());
}

#[test]
fn snapshot_surfaces_registration_failure() {
    // Registration failure: configured is still the binding from the DB, registered
    // is empty and error has a value
    let runtime = QuickAccessRuntime {
        registered: None,
        last_error: Some("Another process has already registered".to_string()),
        ..QuickAccessRuntime::default()
    };
    let settings = WorkspaceSettings {
        quick_access_hotkey: Some("Control+Alt+K".to_string()),
        ..WorkspaceSettings::default()
    };
    let status = runtime.snapshot(&settings);
    assert_eq!(status.configured_accelerator, "Control+Alt+K");
    assert!(status.registered_accelerator.is_none());
    assert!(status.error.is_some());
}

#[test]
fn snapshot_prefers_registration_error_over_install_error() {
    // When both errors exist, report the more specific one (this grab
    // failure > install failure)
    let runtime = QuickAccessRuntime {
        registered: None,
        last_error: Some("hotkey taken".to_string()),
        install_error: Some("no display".to_string()),
        ..QuickAccessRuntime::default()
    };
    let status = runtime.snapshot(&WorkspaceSettings::default());
    assert_eq!(status.error.as_deref(), Some("hotkey taken"));
}

#[test]
fn snapshot_falls_back_to_install_error() {
    let runtime = QuickAccessRuntime {
        registered: None,
        last_error: None,
        install_error: Some("no display".to_string()),
        ..QuickAccessRuntime::default()
    };
    let status = runtime.snapshot(&WorkspaceSettings::default());
    assert_eq!(status.error.as_deref(), Some("no display"));
}

#[test]
fn snapshot_disabled_when_setting_off() {
    let settings = WorkspaceSettings {
        quick_access_enabled: false,
        ..WorkspaceSettings::default()
    };
    let status = QuickAccessRuntime::default().snapshot(&settings);
    assert!(!status.enabled);
    // When disabled, configured still shows the binding string (the settings page
    // needs to see the "current configuration")
    assert_eq!(status.configured_accelerator, default_accelerator());
    assert!(status.registered_accelerator.is_none());
}

#[test]
fn generator_default_accelerator_parses() {
    assert!(
        parse_accelerator(default_generator_accelerator()).is_ok(),
        "生成器默认绑定必须是合法加速键串"
    );
}

#[test]
fn generator_snapshot_maps_settings_to_status() {
    let runtime = QuickAccessRuntime {
        generator_registered: Some("Ctrl+Shift+G".to_string()),
        ..QuickAccessRuntime::default()
    };
    let settings = WorkspaceSettings {
        generator_panel_enabled: true,
        ..WorkspaceSettings::default()
    };
    let status = GeneratorStatus::snapshot(&runtime, &settings);
    assert!(status.enabled);
    assert_eq!(
        status.configured_accelerator,
        default_generator_accelerator()
    );
    assert_eq!(
        status.registered_accelerator.as_deref(),
        Some("Ctrl+Shift+G")
    );
    assert!(status.error.is_none());
}

#[test]
fn generator_snapshot_surfaces_registration_failure() {
    // Registration failure: configured keeps the binding from the DB, registered
    // is empty and error has a value
    let runtime = QuickAccessRuntime {
        generator_last_error: Some("Another process has already registered".to_string()),
        ..QuickAccessRuntime::default()
    };
    let settings = WorkspaceSettings {
        generator_panel_hotkey: Some("Control+Alt+P".to_string()),
        ..WorkspaceSettings::default()
    };
    let status = GeneratorStatus::snapshot(&runtime, &settings);
    assert_eq!(status.configured_accelerator, "Control+Alt+P");
    assert!(status.registered_accelerator.is_none());
    assert_eq!(
        status.error.as_deref(),
        Some("Another process has already registered")
    );
}

#[test]
fn generator_snapshot_disabled_shows_configured_only() {
    let settings = WorkspaceSettings {
        generator_panel_enabled: false,
        ..WorkspaceSettings::default()
    };
    let status = GeneratorStatus::snapshot(&QuickAccessRuntime::default(), &settings);
    assert!(!status.enabled);
    assert_eq!(
        status.configured_accelerator,
        default_generator_accelerator()
    );
    assert!(status.registered_accelerator.is_none());
    assert!(status.error.is_none());
}

#[test]
fn generator_status_serializes_snake_case_keys() {
    let json = serde_json::to_value(GeneratorStatus::snapshot(
        &QuickAccessRuntime::default(),
        &WorkspaceSettings::default(),
    ))
    .unwrap();
    for key in [
        "enabled",
        "configured_accelerator",
        "registered_accelerator",
        "error",
    ] {
        assert!(json.get(key).is_some(), "missing key: {key}");
    }
    assert!(json.get("configuredAccelerator").is_none());
}

/// Wire-format lock: the status-face field names are the frontend
/// `QuickAccessStatus` contract; if you change them here you must change
/// the TS side in lockstep, otherwise the UI silently reads undefined
/// (far harder to debug than a compile error)
#[test]
fn status_serializes_snake_case_keys() {
    let json =
        serde_json::to_value(QuickAccessRuntime::default().snapshot(&WorkspaceSettings::default()))
            .unwrap();
    for key in [
        "enabled",
        "configured_accelerator",
        "registered_accelerator",
        "error",
    ] {
        assert!(json.get(key).is_some(), "missing key: {key}");
    }
    assert!(json.get("configuredAccelerator").is_none());
}

/// Same as above, for the cross-window event payload
#[test]
fn open_credential_payload_serializes_snake_case_keys() {
    let json = serde_json::to_value(OpenCredentialPayload {
        identity_id: "i1".to_string(),
        credential_id: "c1".to_string(),
    })
    .unwrap();
    assert_eq!(json["identity_id"], "i1");
    assert_eq!(json["credential_id"], "c1");
    assert!(json.get("identityId").is_none());
}
