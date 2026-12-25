//! Read-only org surfaces (`org list` / `org collections` / `org members`) —
//! all **unlock-free**: only the keyring token, the workspace settings row
//! (active vault selector + account binding) and the org API are touched.

use anyhow::Result;
use colored::Colorize;
use persona_core::multi_vault::{OrgApiClient, VaultTarget};

use super::{connect, fingerprint, target as state};
use crate::config::CliConfig;

/// `org list` — the orgs the account belongs to (name / kind / my role /
/// key state / active marker). The key state projects the membership status
/// (the enrollment gate for the org vault key): `confirmed` = the org vault
/// key is available, anything earlier is still waiting on the two-step
/// ceremony.
pub(crate) async fn list(config: &CliConfig) -> Result<()> {
    let conn = connect::resolve_org_connection(config).await?;
    let client = connect::client_for(&conn)?;
    list_with(&client, config).await
}

/// The list body with the server client injected (testable without the
/// OS keyring).
pub(crate) async fn list_with(client: &OrgApiClient, config: &CliConfig) -> Result<()> {
    let db = fingerprint::open_db(config).await?;
    let active = state::read_active_target(&db, &config.workspace.path.to_string_lossy()).await?;

    let orgs = client.list_orgs().await.map_err(connect::http_error)?;

    println!("{}", "🏢 Organizations".cyan().bold());
    println!(
        "  {:<38} {:<20} {:<10} {:<12} {:<22} {}",
        "org id".bright_black(),
        "name".bright_black(),
        "kind".bright_black(),
        "my role".bright_black(),
        "key state".bright_black(),
        "active".bright_black()
    );
    for org in &orgs {
        let target = VaultTarget::Org {
            org_id: org.id.clone(),
        };
        let active_marker = if active == target {
            "✓".green().to_string()
        } else {
            "·".bright_black().to_string()
        };
        println!(
            "  {:<38} {:<20} {:<10} {:<12} {:<22} {}",
            org.id,
            org.name,
            org.kind,
            org.my_role,
            key_state_label(&org.my_status),
            active_marker
        );
    }
    if orgs.is_empty() {
        println!(
            "  {}",
            "(no organizations — personal vault only)".bright_black()
        );
    }
    // The personal vault always exists and is the default target.
    let personal_marker = if active == VaultTarget::Personal {
        "✓".green().to_string()
    } else {
        "·".bright_black().to_string()
    };
    println!(
        "  {:<38} {:<20} {:<10} {:<12} {:<22} {}",
        "personal".bright_black(),
        "Personal vault".bright_black(),
        "personal".bright_black(),
        "-".bright_black(),
        "always available".bright_black(),
        personal_marker
    );
    Ok(())
}

fn key_state_label(my_status: &str) -> String {
    match my_status {
        "confirmed" => "confirmed".green().to_string(),
        "accepted" => "awaiting confirmation".yellow().to_string(),
        "invited" => "not accepted".yellow().to_string(),
        other => other.red().to_string(),
    }
}

/// `org collections <org-id>` — the caller's collections in the org with the
/// effective permission level (`read_only` / `hide_passwords` / `manage`).
/// Read-only by design; grants are managed on the server / owner tooling,
/// never from this surface.
pub(crate) async fn collections(config: &CliConfig, org_id: &str) -> Result<()> {
    let conn = connect::resolve_org_connection(config).await?;
    let client = connect::client_for(&conn)?;
    collections_with(&client, org_id).await
}

pub(crate) async fn collections_with(client: &OrgApiClient, org_id: &str) -> Result<()> {
    let target = VaultTarget::org(org_id.trim())?;
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };
    let cols = client
        .list_collections(&org_id)
        .await
        .map_err(connect::http_error)?;

    println!(
        "{} {}",
        "📁 Collections of".cyan().bold(),
        org_id.bright_cyan()
    );
    if cols.is_empty() {
        println!("  {}", "(no collections granted to you)".bright_black());
        return Ok(());
    }
    for col in &cols {
        println!(
            "  {:<38} {:<28} {}",
            col.id,
            col.name,
            col.my_permission.label().yellow()
        );
    }
    Ok(())
}

/// `org members <org-id>` — the member roster with the enrollment state
/// (`has_public_key` = the fingerprint anchor is hosted, `has_key_envelope` =
/// the org_key envelope was sealed for this member). Used to drive the
/// out-of-band verification before confirming a member.
pub(crate) async fn members(config: &CliConfig, org_id: &str) -> Result<()> {
    let conn = connect::resolve_org_connection(config).await?;
    let client = connect::client_for(&conn)?;
    members_with(&client, org_id).await
}

pub(crate) async fn members_with(client: &OrgApiClient, org_id: &str) -> Result<()> {
    let target = VaultTarget::org(org_id.trim())?;
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };
    let rows = client
        .list_members(&org_id)
        .await
        .map_err(connect::http_error)?;

    println!("{} {}", "👥 Members of".cyan().bold(), org_id.bright_cyan());
    if rows.is_empty() {
        println!("  {}", "(no members)".bright_black());
        return Ok(());
    }
    for m in &rows {
        let flags = format!(
            "public-key: {}  envelope: {}",
            flag(m.has_public_key),
            flag(m.has_key_envelope)
        );
        println!(
            "  {:<38} {:<20} {:<8} {:<10} {}",
            m.account_id,
            m.username,
            m.role,
            m.status,
            flags.bright_black()
        );
    }
    Ok(())
}

fn flag(present: bool) -> String {
    if present {
        "yes".green().to_string()
    } else {
        "no".yellow().to_string()
    }
}
