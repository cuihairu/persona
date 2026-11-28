use super::*;
use crate::config::CliConfig;

/// Resolve the config file the bridge reads/writes: test/env override
/// first (`PERSONA_CONFIG_PATH`), then the platform default location.
fn bridge_config_path() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("PERSONA_CONFIG_PATH") {
        if !p.trim().is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    CliConfig::get_config_path()
}

/// Load the on-disk config **without** env overrides: the bridge
/// round-trips what the user saved, not what the current process
/// environment injects (`load(Option)` would bleed vars like
/// PERSONA_WORKSPACE_PATH into the saved file). Missing or corrupt file
/// falls back to defaults, mirroring `CliConfig::load`.
fn load_cli_config_for_bridge(path: &Path) -> CliConfig {
    if path.exists() {
        CliConfig::load_file(path).unwrap_or_default()
    } else {
        CliConfig::default()
    }
}

/// Body of `get_autolock` (bridge protocol v9): report the configured
/// idle auto-lock timeout. Config metadata like hello/pairing status —
/// no vault unlock, no session, no secret in the reply.
pub(super) async fn run_get_autolock(
    request_id: Option<String>,
) -> Result<BridgeResponse<serde_json::Value>> {
    let path = bridge_config_path()?;
    let config = load_cli_config_for_bridge(&path);
    let payload = AutolockResponse {
        inactivity_timeout_secs: config.security.auto_lock_timeout,
    };
    debug!(
        secs = payload.inactivity_timeout_secs,
        "bridge get_autolock"
    );
    Ok(ok(
        request_id,
        "autolock_response",
        serde_json::to_value(&payload)?,
    ))
}

/// Body of `set_autolock`: persist the idle auto-lock timeout to the CLI
/// config file and apply it to the running daemon immediately (the same
/// process global the CLI startup path seeds). Session-authenticated but
/// not gesture-gated — it changes the daemon's security posture without
/// touching secret material.
pub(super) async fn run_set_autolock(
    request_id: Option<String>,
    parsed: SetAutolockPayload,
) -> Result<BridgeResponse<serde_json::Value>> {
    let path = bridge_config_path()?;
    // Strict load on the write arm: a corrupt config must fail the write
    // instead of being silently replaced with defaults (that would drop
    // the user's workspace path). The tolerant fallback is only for the
    // read arm above.
    let mut config = if path.exists() {
        CliConfig::load_file(&path)?
    } else {
        CliConfig::default()
    };
    config.security.auto_lock_timeout = parsed.inactivity_timeout_secs;
    config.save(Some(&path))?;
    crate::commands::service::init_auto_lock_from_config(parsed.inactivity_timeout_secs);
    debug!(secs = parsed.inactivity_timeout_secs, "bridge set_autolock");
    let payload = AutolockResponse {
        inactivity_timeout_secs: parsed.inactivity_timeout_secs,
    };
    Ok(ok(
        request_id,
        "autolock_response",
        serde_json::to_value(&payload)?,
    ))
}
