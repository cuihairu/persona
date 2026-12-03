use super::*;

/// The "now" a time-based code is computed at: Steam Guard entries honor the
/// device-local QueryTime calibration (`totp steam-time`, `steam.time_offset_secs`
/// in the CLI config — deliberately not synced vault state); RFC TOTP entries
/// and uncalibrated Steam entries use the plain local clock.
pub(crate) fn calibrated_now(
    config: &CliConfig,
    data: &CredentialData,
) -> chrono::DateTime<chrono::Utc> {
    let now = chrono::Utc::now();
    if let CredentialData::GameToken(gt) = data {
        if gt.provider == PROVIDER_STEAM_GUARD {
            if let Some(offset) = config.steam.time_offset_secs {
                return now + chrono::Duration::seconds(offset);
            }
        }
    }
    now
}

pub(crate) async fn generate_codes(
    config: &CliConfig,
    ui: &dyn crate::utils::prompt::PromptUi,
    id: Uuid,
    watch: bool,
    counter: Option<u64>,
) -> Result<()> {
    let service = init_service(config, ui).await?;
    let credential = service
        .get_credential(&id)
        .await
        .into_anyhow()?
        .ok_or_else(|| anyhow!("Credential {} not found", id))?;
    if !matches!(credential.credential_type, CredentialType::TwoFactor) {
        bail!("Credential {} is not a TOTP entry", id);
    }
    let data = match service
        .get_credential_data(&id)
        .await
        .into_anyhow()?
        .ok_or_else(|| anyhow!("Unable to decrypt credential {}", id))?
    {
        // RFC TOTP and game tokens (e.g. Steam Guard) both fetch codes through the core scheduler
        d @ (CredentialData::TwoFactor(_) | CredentialData::GameToken(_)) => d,
        _ => bail!("Credential {} does not contain TOTP data", id),
    };

    // HOTP (RFC 4226) is counter-based: the scheduler does not know the caller's
    // counter, so branch to core hotp_code here; core reports that HOTP is not
    // supported for offline generation, so a consumer that misses the check does
    // not silently get a wrong code.
    if let CredentialData::TwoFactor(tf) = &data {
        if tf.hotp.unwrap_or(false) {
            if watch {
                bail!(
                    "watch mode is for time-based TOTP entries; HOTP codes advance per use — use --counter instead"
                );
            }
            let counter = counter.unwrap_or_else(|| tf.initial_counter.unwrap_or(0));
            let code = hotp_code(tf, counter)?;
            println!(
                "HOTP code for {} (counter {}): {} — next counter: {}",
                credential.name.bright_cyan(),
                counter,
                code.bold().bright_blue(),
                counter + 1
            );
            return Ok(());
        }
    }
    if counter.is_some() {
        bail!("--counter applies to HOTP entries only");
    }

    if watch {
        loop {
            let generated = generate_code_at(&data, calibrated_now(config, &data))?;
            println!(
                "{} → {} ({}s remaining)",
                chrono::Utc::now().format("%H:%M:%S"),
                generated.code.bold().bright_blue(),
                generated.remaining_seconds
            );
            std::thread::sleep(Duration::from_secs(1));
        }
    } else {
        let generated = generate_code_at(&data, calibrated_now(config, &data))?;
        println!(
            "TOTP code for {}: {} ({}s remaining)",
            credential.name.bright_cyan(),
            generated.code.bold().bright_blue(),
            generated.remaining_seconds
        );
    }
    // unreachable if watch loop
    // but keep Ok for completeness
    #[allow(unreachable_code)]
    Ok(())
}
