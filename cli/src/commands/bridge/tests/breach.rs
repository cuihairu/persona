use super::*;
use crate::commands::bridge::breach::run_check_breaches_with;

/// Deterministic stand-in for the HIBP checker: flags exactly the seeded
/// weak password's digest (the real HIBP count for "123456"), reports
/// everything else as unseen. No test traffic ever leaves the machine.
struct StubChecker;

#[async_trait::async_trait]
impl persona_core::BreachChecker for StubChecker {
    async fn breach_counts(
        &self,
        sha1_hex: &[String],
    ) -> anyhow::Result<std::collections::HashMap<String, u64>> {
        let known = persona_core::sha1_hex_upper("123456");
        Ok(sha1_hex
            .iter()
            .map(|d| (d.clone(), if *d == known { 3_730_471 } else { 0 }))
            .collect())
    }
}

/// Bridge protocol v9: `check_breaches` over the public request path. Seeds
/// the same vault as the `health_scan` cases, then checks the breached
/// bucket + breach_count, the offline `health_scan` untouched-by-network
/// shape, the session gate, the checker-unavailable degrade, and the
/// locked-vault refusal.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn check_breaches_protocol_cases() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, _identity_id) = seeded_bridge().await;

    let save = |name: &str, origin: &str, password: &str| {
        request(
            "save_credential",
            serde_json::json!({
                "origin": origin,
                "user_gesture": true,
                "username": "alice@example.com",
                "password": password,
                "name_hint": name
            }),
        )
    };

    for name in ["Repo admin", "Repo forum"] {
        let resp = handle_request(
            &db_path,
            &state_dir,
            save(name, "https://github.com", "123456"),
        )
        .await
        .unwrap();
        assert!(resp.ok, "seed save must succeed: {:?}", resp.error);
    }
    let resp = handle_request(
        &db_path,
        &state_dir,
        save(
            "Wiki admin",
            "https://wiki.example.org",
            "correct-horse-battery-staple-42!",
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "seed save (strong) must succeed: {:?}", resp.error);

    // ---- check_breaches with the injected stub: breached bucket ----
    let resp = run_check_breaches_with(&db_path, Some("req-b1".into()), &|| {
        Ok(std::sync::Arc::new(StubChecker) as std::sync::Arc<dyn persona_core::BreachChecker>)
    })
    .await
    .unwrap();
    assert_eq!(resp.request_id.as_deref(), Some("req-b1"));
    assert_eq!(resp.kind, "health_scan_response");
    let payload = resp.payload.unwrap();
    assert_eq!(payload["breach_status"].as_str(), Some("checked"));
    assert_eq!(payload["total_credentials"].as_u64(), Some(3));

    let breached = payload["breached"].as_array().unwrap();
    assert_eq!(
        breached.len(),
        2,
        "both 123456 logins flagged: {breached:?}"
    );
    for entry in breached {
        assert_eq!(entry["breach_count"].as_u64(), Some(3_730_471));
        assert_eq!(entry["severity"].as_str(), Some("high"));
        assert!(entry["item_id"].is_string());
    }
    let names: Vec<&str> = breached
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"Repo admin"));
    assert!(names.contains(&"Repo forum"));

    // The strong secret must be absent from the breached bucket and carry
    // no breach_count in the other buckets it appears in (weak).
    let weak = payload["weak"].as_array().unwrap();
    assert_eq!(weak.len(), 2, "weak bucket unchanged by the breach rule");
    for entry in weak {
        assert!(
            entry["breach_count"].is_null(),
            "only breached entries carry breach_count"
        );
    }

    // ---- checker construction failure degrades to offline scan ----
    let resp = run_check_breaches_with(&db_path, None, &|| Err(anyhow::anyhow!("no network path")))
        .await
        .unwrap();
    assert!(resp.ok, "unavailable degrade must not fail the request");
    let payload = resp.payload.unwrap();
    assert_eq!(payload["breach_status"].as_str(), Some("unavailable"));
    assert!(
        payload["breached"].as_array().unwrap().is_empty(),
        "offline scan reports no breach facts"
    );
    assert_eq!(payload["total_credentials"].as_u64(), Some(3));

    // ---- session gate ----
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "1");
    let err = handle_request(
        &db_path,
        &state_dir,
        request("check_breaches", serde_json::json!({})),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("pairing_required"),
        "unpaired session must be refused: {err}"
    );
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");

    // ---- locked vault refused ----
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    let err = run_check_breaches_with(&db_path, None, &|| {
        Ok(std::sync::Arc::new(StubChecker) as std::sync::Arc<dyn persona_core::BreachChecker>)
    })
    .await
    .unwrap_err();
    assert!(
        err.to_string().starts_with("locked"),
        "locked vault must refuse: {err}"
    );
}
