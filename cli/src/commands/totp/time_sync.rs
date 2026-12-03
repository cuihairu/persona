use persona_core::crypto::steam::{clock_offset_secs, parse_query_time_response};

use super::*;

/// `totp steam-time`: calibrate Steam Guard code generation against Steam's
/// server clock.
///
/// Network boundary: the ONLY Steam endpoint touched is the unauthenticated
/// ITwoFactorService/QueryTime endpoint (no account data in either direction,
/// never any vault content). The resulting offset is device-local state in the
/// CLI config file — deliberately NOT vault settings, which sync across
/// devices and would poison other machines' clocks. Without a stored offset,
/// code generation uses the plain local clock (the fallback this command
/// never makes mandatory).
///
/// Write arms strictly reload the config file right before persisting (the
/// autolock standard): a config written by another process since startup must
/// not be silently replaced with this session's stale copy.
pub(crate) async fn steam_time_sync(
    config: &CliConfig,
    config_override: Option<&std::path::Path>,
    check: bool,
    clear: bool,
) -> Result<()> {
    let write_path = match config_override {
        Some(p) => p.to_path_buf(),
        None => CliConfig::get_config_path()?,
    };

    if clear {
        let mut cfg = if write_path.exists() {
            CliConfig::load_file(&write_path)?
        } else {
            config.clone()
        };
        cfg.steam.time_offset_secs = None;
        cfg.steam.time_calibrated_at = None;
        cfg.save(Some(&write_path))?;
        println!(
            "{}",
            "Steam Guard clock offset cleared — codes use the plain local clock.".yellow()
        );
        return Ok(());
    }

    println!(
        "{}",
        "🕰 Querying Steam server time (unauthenticated QueryTime; no account data sent)...".cyan()
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .context("Failed to build HTTP client")?;
    let response = client
        .post(persona_core::crypto::steam::QUERY_TIME_URL)
        .json(&serde_json::json!({}))
        .send()
        .await
        .context("QueryTime request failed (is the network reachable? code generation itself still works offline)")?;
    if !response.status().is_success() {
        bail!("QueryTime endpoint returned HTTP {}", response.status());
    }
    let body = response
        .text()
        .await
        .context("Failed to read the QueryTime response body")?;
    let server = parse_query_time_response(&body)?;
    let local = chrono::Utc::now().timestamp();
    let offset = clock_offset_secs(server, local);

    println!(
        "  Server time: {}",
        chrono::DateTime::from_timestamp(server, 0)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339()
    );
    println!("  Local time:  {}", chrono::Utc::now().to_rfc3339());
    println!(
        "  Offset:      {} ({} to ADD to the local clock for Steam Guard codes)",
        if offset >= 0 {
            format!("+{offset}")
        } else {
            offset.to_string()
        }
        .bold()
        .bright_blue(),
        humanize_secs(offset)
    );
    if offset.abs() >= 60 {
        println!(
            "  {} Offset is over a minute — worth checking this machine's NTP setup as well.",
            "⚠".yellow()
        );
    }

    if check {
        println!("(check only — nothing saved; run without --check to persist)");
        return Ok(());
    }

    let mut cfg = if write_path.exists() {
        CliConfig::load_file(&write_path)?
    } else {
        config.clone()
    };
    cfg.steam.time_offset_secs = Some(offset);
    cfg.steam.time_calibrated_at = Some(chrono::Utc::now().to_rfc3339());
    cfg.save(Some(&write_path))?;
    println!(
        "{} Offset saved to {} — `totp code` / `totp watch` now calibrate Steam Guard codes.",
        "✓".green(),
        write_path.display()
    );
    Ok(())
}

fn humanize_secs(secs: i64) -> String {
    let sign = if secs < 0 { "-" } else { "" };
    let abs = secs.abs();
    if abs >= 60 {
        format!("{sign}{}m {}s", abs / 60, abs % 60)
    } else {
        format!("{sign}{abs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn humanize_secs_formats_minutes_and_seconds() {
        assert_eq!(humanize_secs(0), "0s");
        assert_eq!(humanize_secs(45), "45s");
        assert_eq!(humanize_secs(-45), "-45s");
        assert_eq!(humanize_secs(125), "2m 5s");
        assert_eq!(humanize_secs(-3720), "-62m 0s");
    }
}

#[cfg(test)]
mod config_tests {
    use super::super::codes::calibrated_now;
    use super::*;

    /// The steam-time command persists to the config file the session was
    /// started with (the --config override), strictly reloading before the
    /// write: `clear` resets the offset even when the on-disk file was
    /// written by another process after startup.
    #[tokio::test]
    async fn steam_time_clear_resets_offset_in_the_overridden_config_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");

        // A session started with a saved offset...
        let startup = CliConfig {
            steam: crate::config::SteamConfig {
                time_offset_secs: Some(-42),
                time_calibrated_at: Some("2026-12-03T00:00:00Z".to_string()),
            },
            ..CliConfig::default()
        };
        startup.save(Some(&path)).unwrap();

        // ...while another process has since re-written the file with a
        // different offset (the strict reload must win, not the stale copy).
        let on_disk = CliConfig {
            steam: crate::config::SteamConfig {
                time_offset_secs: Some(300),
                time_calibrated_at: Some("2026-12-03T09:00:00Z".to_string()),
            },
            workspace: crate::config::WorkspaceConfig {
                path: dir.path().to_path_buf(),
                version: "0.1.0".to_string(),
            },
            ..CliConfig::default()
        };
        on_disk.save(Some(&path)).unwrap();

        steam_time_sync(&startup, Some(&path), false, true)
            .await
            .expect("clear succeeds");

        let reloaded = CliConfig::load_file(&path).unwrap();
        assert_eq!(reloaded.steam.time_offset_secs, None, "offset cleared");
        assert_eq!(reloaded.steam.time_calibrated_at, None);
        // Unrelated sections survive the strict reload (not the stale clone)
        assert_eq!(reloaded.workspace.path, dir.path());
    }

    /// Offset application: only steam_guard entries are calibrated, and only
    /// when an offset is stored; RFC TOTP entries always use the local clock.
    #[test]
    fn calibrated_now_applies_offset_to_steam_entries_only() {
        let mut config = CliConfig::default();
        config.steam.time_offset_secs = Some(90);

        let steam = CredentialData::GameToken(GameTokenData {
            provider: PROVIDER_STEAM_GUARD.to_string(),
            secret_key: "MDAxMjM0NTY3ODlhYmNkZWZnaGo=".to_string(),
            issuer: "Steam".to_string(),
            account_name: "alice".to_string(),
            url: None,
            identity_secret: None,
            device_id: None,
            serial_number: None,
        });
        let rfc = CredentialData::TwoFactor(TwoFactorData {
            secret_key: "JBSWY3DPEHPK3PXP".to_string(),
            issuer: "Example".to_string(),
            account_name: "alice".to_string(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
            hotp: None,
            initial_counter: None,
        });
        let vendor_bound = CredentialData::GameToken(GameTokenData {
            provider: "tencent_security".to_string(),
            secret_key: String::new(),
            issuer: "Tencent".to_string(),
            account_name: "alice".to_string(),
            url: None,
            identity_secret: None,
            device_id: None,
            serial_number: None,
        });

        let before = chrono::Utc::now();
        let steam_now = calibrated_now(&config, &steam);
        let after = chrono::Utc::now() + chrono::Duration::seconds(90);
        assert!(
            steam_now >= before + chrono::Duration::seconds(90) && steam_now <= after,
            "steam entry must be shifted by the stored offset"
        );

        let now0 = chrono::Utc::now();
        let rfc_now = calibrated_now(&config, &rfc);
        assert!(
            rfc_now >= now0 && rfc_now <= chrono::Utc::now(),
            "RFC TOTP entries never take the steam offset"
        );
        let vendor_now = calibrated_now(&config, &vendor_bound);
        assert!(
            vendor_now >= now0 && vendor_now <= chrono::Utc::now(),
            "non-steam providers never take the steam offset"
        );

        // No stored offset → plain local clock even for steam
        config.steam.time_offset_secs = None;
        let now1 = chrono::Utc::now();
        let plain = calibrated_now(&config, &steam);
        assert!(plain >= now1 && plain <= chrono::Utc::now());
    }

    /// The config section round-trips through TOML and old configs without
    /// the [steam] section still load (missing keys fall back to None).
    #[test]
    fn steam_config_section_roundtrips_and_defaults() {
        let text = r#"
[workspace]
path = "/tmp/ws"
version = "0.1.0"

[steam]
time_offset_secs = -12
time_calibrated_at = "2026-12-03T00:00:00Z"
"#;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, text).unwrap();
        let config = CliConfig::load_file(&path).unwrap();
        assert_eq!(config.steam.time_offset_secs, Some(-12));
        assert_eq!(
            config.steam.time_calibrated_at.as_deref(),
            Some("2026-12-03T00:00:00Z")
        );

        let path = dir.path().join("old.toml");
        std::fs::write(
            &path,
            "[workspace]\npath = \"/tmp/ws\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let config = CliConfig::load_file(&path).unwrap();
        assert_eq!(config.steam.time_offset_secs, None);
    }
}
