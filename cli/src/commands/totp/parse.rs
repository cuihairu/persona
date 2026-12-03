use super::template::{FinalTotpConfig, TotpTemplate};
use super::*;

pub(crate) fn parse_otpauth_uri(uri: &str) -> Result<TotpTemplate> {
    let url = url::Url::parse(uri).context("Invalid otpauth URI")?;
    if url.scheme() != "otpauth" {
        bail!("URI must start with otpauth://");
    }
    let host = url.host_str().unwrap_or_default();
    if host != "totp" && host != "hotp" {
        bail!("Only otpauth TOTP/HOTP URIs are supported");
    }
    let is_hotp = host == "hotp";
    let path = url.path().trim_start_matches('/');
    let (issuer_label, account_label) = if let Some(pos) = path.find(':') {
        (
            path[..pos].trim().to_string(),
            path[pos + 1..].trim().to_string(),
        )
    } else {
        ("".into(), path.to_string())
    };

    let mut secret = None;
    let mut issuer = if issuer_label.is_empty() {
        None
    } else {
        Some(issuer_label)
    };
    let mut account = if account_label.is_empty() {
        None
    } else {
        Some(account_label)
    };
    let mut algorithm = None;
    let mut digits = None;
    let mut period = None;
    let mut counter = None;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "secret" => secret = Some(value.to_string()),
            "issuer" => issuer = Some(value.to_string()),
            "account" => account = Some(value.to_string()),
            "algorithm" => algorithm = Some(value.to_string()),
            "digits" => digits = value.parse().ok(),
            "period" => period = value.parse().ok(),
            "counter" => counter = value.parse().ok(),
            _ => {}
        }
    }

    Ok(TotpTemplate {
        secret,
        issuer,
        account,
        algorithm,
        digits,
        period,
        hotp: Some(is_hotp),
        counter,
    })
}

pub(crate) fn decode_qr_file(path: &PathBuf) -> Result<String> {
    let img =
        image::open(path).with_context(|| format!("Failed to open QR image {}", path.display()))?;
    let gray = img.to_luma8();
    let mut prepared = PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        bail!("No QR code detected in {}", path.display());
    }
    let (_, content) = grids[0]
        .decode()
        .map_err(|e| anyhow!("Failed to decode QR: {}", e))?;
    Ok(content)
}

/// Resolve the shared_secret for setup-steam from a Steam-form otpauth URI:
/// the secret parameter is the same shared_secret **base32-encoded**, and the
/// URI must be marked as Steam (label prefix `Steam:` or issuer=Steam,
/// case-insensitive) — otherwise an ordinary RFC TOTP seed could be silently
/// mis-decoded into a steam_guard entry whose 5-char Steam code is wrong for
/// the issuing site. Returns the canonical storage form (standard base64) and
/// the label account (None when the URI carries no usable account).
pub(crate) fn steam_secret_from_otpauth(uri: &str) -> Result<(String, Option<String>)> {
    let url = url::Url::parse(uri).context("Invalid otpauth URI")?;
    if url.scheme() != "otpauth" {
        bail!("URI must start with otpauth://");
    }
    if url.host_str().unwrap_or_default() != "totp" {
        bail!("Only otpauth TOTP URIs are supported for Steam");
    }
    let path = url.path().trim_start_matches('/');
    // Same label convention as parse_otpauth_uri: `issuer:account` when a
    // colon splits the label, otherwise the whole label is the account (the
    // issuer then comes from the query parameter).
    let (label_issuer, label_account) = match path.find(':') {
        Some(pos) => (
            path[..pos].trim().to_string(),
            Some(path[pos + 1..].trim().to_string()).filter(|a| !a.is_empty()),
        ),
        None => (
            path.trim().to_string(),
            Some(path.trim().to_string()).filter(|a| !a.is_empty()),
        ),
    };
    let mut issuer_param = None;
    let mut secret_param = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "secret" => secret_param = Some(value.to_string()),
            "issuer" => issuer_param = Some(value.to_string()),
            _ => {}
        }
    }
    let steam_marked = label_issuer.eq_ignore_ascii_case("steam")
        || issuer_param
            .map(|i| i.eq_ignore_ascii_case("steam"))
            .unwrap_or(false);
    if !steam_marked {
        bail!(
            "This otpauth URI is not marked as Steam (expected a `Steam:` label prefix or \
             issuer=Steam). Use `persona totp setup` for ordinary RFC TOTP entries."
        );
    }
    let secret_param =
        secret_param.ok_or_else(|| anyhow!("otpauth URI carries no secret parameter"))?;
    let secret_b64 = steam_secret_b64_from_base32(&secret_param)?;
    Ok((secret_b64, label_account))
}

fn two_factor_from_template(template: &FinalTotpConfig) -> TwoFactorData {
    // Only for preview code generation before storing: hotp is always None, so the
    // preview path does not hit the core scheduler's HOTP gate (preview takes codes
    // via the path the caller explicitly chose, not via entry markers).
    TwoFactorData {
        secret_key: template.secret.clone(),
        issuer: template.issuer.clone(),
        account_name: template.account.clone(),
        algorithm: template.algorithm.clone(),
        digits: template.digits,
        period: template.period,
        hotp: None,
        initial_counter: None,
    }
}

pub(crate) fn generate_totp_code(template: &FinalTotpConfig) -> Result<(String, u32)> {
    let data = two_factor_from_template(template);
    generate_totp_code_from_data(&data)
}

pub(crate) fn generate_hotp_code(template: &FinalTotpConfig, counter: u64) -> Result<String> {
    hotp_code(&two_factor_from_template(template), counter)
}

fn generate_totp_code_from_data(data: &TwoFactorData) -> Result<(String, u32)> {
    // Protocol logic has been consolidated into core (RFC 4226/6238); the CLI only calls it.
    let code = totp_now(data)?;
    Ok((code.code, code.remaining_seconds))
}
pub(crate) fn normalize_origin_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("URL cannot be empty");
    }

    let url =
        url::Url::parse(trimmed).or_else(|_| url::Url::parse(&format!("https://{trimmed}")))?;
    let scheme = url.scheme();
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow!("Invalid URL: missing host"))?;

    Ok(format!("{scheme}://{host}"))
}
