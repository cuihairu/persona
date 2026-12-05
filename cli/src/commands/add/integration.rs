use super::*;

use crate::config::CliConfig;

use crate::utils::prompt::scripted::ScriptedUi;

use std::sync::Mutex;

use tempfile::TempDir;

/// Serializes env mutations against the bridge and service tests.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn lock_process_env() -> (
    std::sync::MutexGuard<'static, ()>,
    std::sync::MutexGuard<'static, ()>,
) {
    // Recover from a poisoned lock: a panicking sibling test must not
    // cascade into every other env-gated test.
    fn lock_or_recover(lock: &Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
        lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
    (
        lock_or_recover(&crate::commands::bridge::tests::ENV_LOCK),
        lock_or_recover(&ENV_LOCK),
    )
}

fn config_for(dir: &TempDir) -> CliConfig {
    let mut config = CliConfig::default();
    config.workspace.path = dir.path().to_path_buf();
    config
}

fn args(
    name: Option<&str>,
    identity_type: Option<&str>,
    description: Option<&str>,
    email: Option<&str>,
    yes: bool,
) -> AddArgs {
    AddArgs {
        name: name.map(String::from),
        identity_type: identity_type.map(String::from),
        description: description.map(String::from),
        email: email.map(String::from),
        phone: None,
        yes,
        from_file: None,
        set_active: false,
    }
}

#[test]
fn validate_identity_bounds() {
    let mut identity = Identity::new("ok".to_string(), IdentityType::Personal);
    validate_identity(&identity).expect("valid identity");

    // Over-long name.
    let long = "x".repeat(51);
    identity.name = long;
    let err = validate_identity(&identity).unwrap_err();
    assert!(err.to_string().contains("cannot exceed 50"));

    // Unknown type string becomes Custom via non-interactive parsing.
    let parsed = "weird"
        .parse::<IdentityType>()
        .unwrap_or(IdentityType::Custom("weird".into()));
    let mut identity = Identity::new("t".to_string(), parsed);
    identity.email = Some("a@b.c".to_string());
    validate_identity(&identity).expect("custom type is fine");
}

mod activation;
mod input;
