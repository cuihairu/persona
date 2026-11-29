use super::*;

/// Body of `lock_now` (bridge protocol v9): lock the vault by clearing
/// the bridge's master-password process env (`PERSONA_MASTER_PASSWORD`)
/// — the same variable every unlocked path derives its lock state from
/// (`open_unlocked_service` errors `locked`, `compute_status` reports
/// `locked: true` once it is gone). Session-authenticated: flipping the
/// daemon's security posture must require the paired, signed session
/// even though locking itself leaks no secret. Idempotent — locking an
/// already-locked vault still answers `locked: true`.
pub(super) async fn run_lock_now(
    request_id: Option<String>,
) -> Result<BridgeResponse<serde_json::Value>> {
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    debug!("bridge lock_now: master password cleared, vault locked");
    let payload = LockNowResponse { locked: true };
    Ok(ok(
        request_id,
        "lock_now_response",
        serde_json::to_value(&payload)?,
    ))
}
