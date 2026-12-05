use super::*;

// -----------------------------------------------------------------------
// token management
// -----------------------------------------------------------------------

/// Scope vocabulary parsing: consistent with the serde snake_case of core `ConnectItemType`.
/// The error message lists every legal value (fail-fast, no nearest-neighbor guessing).
pub(super) fn parse_item_type(raw: &str) -> Result<ConnectItemType> {
    let value = serde_json::Value::String(raw.to_string());
    serde_json::from_value(value).map_err(|_| {
        anyhow!(
            "unknown item type {raw:?} (valid: password, api_key, totp, note, \
                 bank_card, server_config, certificate, game_account, identity, \
                 software_license)"
        )
    })
}

/// Parse the `--expires-in` duration: `<positive integer><s|m|h|d>` (e.g. `30d`, `12h`, `30m`).
/// A relative duration counted from creation time; omitting it means never expiring (existing semantics).
pub(super) fn parse_expires_in(raw: &str) -> Result<chrono::Duration> {
    let Some(idx) = raw.find(|c: char| !c.is_ascii_digit()) else {
        bail!("invalid duration {raw:?}: expected <number><unit> like 30d, 12h, 30m");
    };
    let (digits, unit) = raw.split_at(idx);
    let amount: i64 = digits
        .parse()
        .map_err(|_| anyhow!("invalid duration {raw:?}: number out of range"))?;
    if amount <= 0 {
        bail!("invalid duration {raw:?}: must be positive");
    }
    let multiplier: i64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        other => bail!("invalid duration {raw:?}: unknown unit {other:?} (valid: s, m, h, d)"),
    };
    let seconds = amount
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow!("invalid duration {raw:?}: out of range"))?;
    chrono::Duration::try_seconds(seconds)
        .ok_or_else(|| anyhow!("invalid duration {raw:?}: out of range"))
}

pub(super) fn type_name(t: &ConnectItemType) -> &'static str {
    match t {
        ConnectItemType::Password => "password",
        ConnectItemType::ApiKey => "api_key",
        ConnectItemType::Totp => "totp",
        ConnectItemType::Note => "note",
        ConnectItemType::BankCard => "bank_card",
        ConnectItemType::ServerConfig => "server_config",
        ConnectItemType::Certificate => "certificate",
        ConnectItemType::GameAccount => "game_account",
        ConnectItemType::Identity => "identity",
        ConnectItemType::SoftwareLicense => "software_license",
    }
}

/// Scope summary (same information as the desktop list): identity + type + read-only.
pub(super) fn scope_summary(scope: &ConnectTokenScope) -> String {
    let identity_part = if scope.identities.is_empty() {
        "all identities".to_string()
    } else {
        format!("{} identit{}", scope.identities.len(), {
            if scope.identities.len() == 1 {
                "y"
            } else {
                "ies"
            }
        })
    };
    let type_part = if scope.item_types.is_empty() {
        "all types".to_string()
    } else {
        scope
            .item_types
            .iter()
            .map(type_name)
            .collect::<Vec<_>>()
            .join(",")
    };
    format!("{identity_part} · {type_part} · read-only")
}

pub(super) async fn create_token(
    config: &CliConfig,
    ui: &dyn PromptUi,
    label: &str,
    identity_names: &[String],
    item_types: &[String],
    expires_in: Option<&str>,
) -> Result<()> {
    let label = label.trim();
    if label.is_empty() {
        bail!("--label must not be blank");
    }
    if label.len() > 128 {
        bail!("--label must be at most 128 bytes");
    }

    // Type/duration parsing happens before unlocking: wrong parameters should not prompt for a password
    let types = item_types
        .iter()
        .map(|raw| parse_item_type(raw))
        .collect::<Result<Vec<_>>>()?;
    let ttl = expires_in.map(parse_expires_in).transpose()?;

    let service = open_unlocked(config, ui, None).await?;

    let mut identity_ids = Vec::new();
    for name in identity_names {
        let identity = service
            .get_identity_by_name(name)
            .await
            .map_err(|e| anyhow!("Failed to load identity: {}", e))?
            .with_context(|| format!("Identity '{name}' not found"))?;
        identity_ids.push(identity.id);
    }

    let scope = ConnectTokenScope {
        identities: identity_ids,
        item_types: types,
        verbs: vec![ConnectVerb::Read],
    };
    let (token, row) = service
        .create_connect_token(
            label.to_string(),
            scope,
            None,
            ttl.map(|d| chrono::Utc::now() + d),
        )
        .await
        .into_anyhow()
        .context("failed to create connect token")?;

    println!("{}", "🔑 Connect token created".cyan().bold());
    println!("{}", token.green().bold());
    println!(
        "{}",
        "⚠️  Copy it now — the plaintext is shown only once and cannot be recovered.".yellow()
    );
    println!("   label:      {label}");
    println!("   id:         {}", row.id);
    println!("   fingerprint: {}", row.fingerprint);
    println!("   scope:      {}", scope_summary(&row.scope));
    match row.expires_at {
        Some(at) => println!("   expires at: {}", at.to_rfc3339()),
        None => {
            println!("   expires at: never (pass --expires-in <n><s|m|h|d> to bound the lifetime)")
        }
    }
    println!(
        "   {}",
        "Point your tool at http://127.0.0.1:<port>/api/v1/connect/ with".bright_black()
    );
    println!(
        "   {}",
        "`Authorization: Bearer <token>`; start the listener with `persona connect serve`."
            .bright_black()
    );
    Ok(())
}

pub(super) async fn list_tokens(config: &CliConfig, ui: &dyn PromptUi) -> Result<()> {
    let service = open_unlocked(config, ui, None).await?;
    let tokens = service
        .list_connect_tokens()
        .await
        .into_anyhow()
        .context("failed to list connect tokens")?;

    println!("{}", "🔑 Connect tokens".cyan().bold());
    if tokens.is_empty() {
        println!("(none) — create one with `persona connect token create`");
        return Ok(());
    }
    for row in tokens {
        let expired = row.expired();
        let state = if row.revoked_at.is_some() {
            "revoked".red()
        } else if expired {
            "expired".yellow()
        } else {
            "active".green()
        };
        println!(
            "{}  {:<24} {}  {}",
            state,
            row.label,
            row.fingerprint.bright_black(),
            scope_summary(&row.scope)
        );
        println!("    id: {}  {}", row.id, {
            match (&row.last_used_at, &row.revoked_at) {
                (_, Some(at)) => format!("revoked at {}", at.to_rfc3339()),
                (Some(at), None) => format!("last used {}", at.to_rfc3339()),
                (None, None) => "never used".to_string(),
            }
        });
        if let Some(at) = row.expires_at {
            if row.revoked_at.is_none() {
                println!("    expires at: {}", at.to_rfc3339());
            }
        }
    }
    Ok(())
}

pub(super) async fn revoke_token(
    config: &CliConfig,
    ui: &dyn PromptUi,
    target: &str,
) -> Result<()> {
    let service = open_unlocked(config, ui, None).await?;

    // UUID matches by id; otherwise exact-match by fingerprint (the list shows fingerprints, so copy-paste just works)
    let id = match uuid::Uuid::parse_str(target) {
        Ok(id) => id,
        Err(_) => {
            let hit = service
                .list_connect_tokens()
                .await
                .into_anyhow()
                .context("failed to list connect tokens")?
                .into_iter()
                .find(|row| row.fingerprint == target)
                .with_context(|| format!("no token with id or fingerprint {target:?}"))?;
            hit.id
        }
    };
    let already_revoked = !service
        .revoke_connect_token(&id)
        .await
        .into_anyhow()
        .context("failed to revoke connect token")?;
    // Idempotent: core returns false for an already-revoked token (and does not re-audit) — report it as-is
    if already_revoked {
        println!(
            "{}",
            format!("Token {id} was already revoked (no-op)").yellow()
        );
    } else {
        println!("{}", format!("✓ Token {id} revoked").green());
    }
    Ok(())
}
