use super::*;

/// The checker factory is injectable so tests can flag seeded vaults
/// deterministically — no test ever touches the network. Production
/// passes the k-anonymity HIBP checker (only the 5-char SHA-1 prefix
/// ever leaves the machine; the secret material never does).
pub(super) type CheckerFactory =
    dyn Fn() -> Result<std::sync::Arc<dyn persona_core::BreachChecker>> + Send + Sync;

/// Body of `check_breaches` (bridge protocol v9): rerun the Watchtower
/// scan with the breach rule enabled and return the same bucketed,
/// metadata-only report shape as `health_scan` — plus the breached
/// bucket and `breach_status: "checked"`. Construction failure of the
/// checker (rare) degrades honestly to `breach_status: "unavailable"`
/// with the offline scan, mirroring the CLI `--check-breaches` path.
pub(super) async fn run_check_breaches_with(
    db_path: &Path,
    request_id: Option<String>,
    make_checker: &CheckerFactory,
) -> Result<BridgeResponse<serde_json::Value>> {
    let (service, _active_identity_id) = open_unlocked_service(db_path).await?;

    let checker = match make_checker() {
        Ok(c) => Some(c),
        Err(e) => {
            debug!(error = %e, "breach checker unavailable; scanning offline");
            None
        }
    };
    let breach_status = if checker.is_some() {
        "checked"
    } else {
        "unavailable"
    };
    let report = service
        .scan_health_with(
            persona_core::HealthScanConfig::default(),
            checker.as_deref(),
        )
        .await?;
    let payload = super::health::scan_response_from(&report, breach_status);
    debug!(
        total = payload.total_credentials,
        breached = payload.breached.len(),
        breach_status,
        "vault breach check served over the bridge"
    );
    Ok(ok(
        request_id,
        "health_scan_response",
        serde_json::to_value(payload)?,
    ))
}

/// Production entry: the k-anonymity HIBP checker.
pub(super) async fn run_check_breaches(
    db_path: &Path,
    request_id: Option<String>,
) -> Result<BridgeResponse<serde_json::Value>> {
    run_check_breaches_with(db_path, request_id, &|| {
        Ok(std::sync::Arc::new(persona_core::HibpBreachChecker::new()?)
            as std::sync::Arc<dyn persona_core::BreachChecker>)
    })
    .await
}
