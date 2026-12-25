//! `org switch <target>` — set the active vault target for sync and future
//! reads (MT-CLIENT-002). `personal` always exists and is the default; an org
//! target is **verified against the server before it is persisted** — a wrong
//! org id, a stale token, or a not-yet-confirmed membership refuses and the
//! stored selection is left untouched (fail closed, never a silent personal
//! fallback).

use anyhow::{anyhow, bail, Result};
use colored::Colorize;
use persona_core::multi_vault::{OrgApiClient, VaultTarget};

use super::{connect, fingerprint, target as state};
use crate::config::CliConfig;
use crate::utils::prompt::PromptUi;

pub(crate) async fn switch(
    config: &CliConfig,
    target_arg: &str,
    force: bool,
    ui: &dyn PromptUi,
) -> Result<()> {
    let target = parse_target(target_arg)?;
    match &target {
        // Personal needs no server contact at all (it always exists).
        VaultTarget::Personal => switch_verified(None, config, target, force, ui).await,
        VaultTarget::Org { .. } => {
            let conn = connect::resolve_org_connection(config).await?;
            let client = connect::client_for(&conn)?;
            switch_verified(Some(&client), config, target, force, ui).await
        }
    }
}

/// The verified switch (the server client is injected so the flow is testable
/// without the OS keyring). `client` is required for org targets and unused
/// for personal.
pub(crate) async fn switch_verified(
    client: Option<&OrgApiClient>,
    config: &CliConfig,
    target: VaultTarget,
    force: bool,
    ui: &dyn PromptUi,
) -> Result<()> {
    let db = fingerprint::open_db(config).await?;
    let workspace_path = config.workspace.path.to_string_lossy().to_string();
    let current = state::read_active_target(&db, &workspace_path).await?;
    if current == target {
        println!(
            "{} The active vault is already {}",
            "ℹ️".blue(),
            current.selector_header().bright_blue().bold()
        );
        return Ok(());
    }

    // Verify org targets against the server before persisting anything.
    let (display_name, detail) = match &target {
        VaultTarget::Personal => ("Personal vault".to_string(), String::new()),
        VaultTarget::Org { org_id } => {
            let client = client.ok_or_else(|| {
                anyhow!("org_api_unavailable: an org target requires a server connection")
            })?;
            verify_membership(client, org_id).await?
        }
    };

    if !force {
        let prompt = format!(
            "Switch the active vault from {} to {} ({})?",
            current.selector_header().yellow(),
            display_name.green(),
            target.selector_header().yellow()
        );
        if !ui.confirm(&prompt, true)? {
            println!("{}", "Switch cancelled.".yellow());
            return Ok(());
        }
    }

    state::write_active_target(&db, &workspace_path, &target).await?;
    println!(
        "{} Switched the active vault to {} ({})",
        "✓".green().bold(),
        display_name.bright_green().bold(),
        target.selector_header()
    );
    if !detail.is_empty() {
        println!("  {}", detail.bright_black());
    }
    Ok(())
}

fn parse_target(target_arg: &str) -> Result<VaultTarget> {
    let target_arg = target_arg.trim();
    if target_arg.eq_ignore_ascii_case("personal") {
        return Ok(VaultTarget::Personal);
    }
    VaultTarget::org(target_arg)
}

/// Membership verification gate: the org must exist in the account's roster,
/// the membership must be `confirmed` (the org vault key envelope is only
/// sealed for confirmed members), and the org must not be suspended.
async fn verify_membership(client: &OrgApiClient, org_id: &str) -> Result<(String, String)> {
    let orgs = client.list_orgs().await.map_err(connect::http_error)?;
    let org = orgs
        .into_iter()
        .find(|o| o.id == org_id)
        .ok_or_else(|| anyhow!("org_not_a_member: {org_id} is not in your organizations"))?;
    if org.my_status != "confirmed" {
        bail!(
            "org_membership_not_confirmed: membership in {} is {}; complete the enrollment first (`persona org confirm {org_id}`)",
            org.name,
            org.my_status
        );
    }
    if org.status != "active" {
        bail!(
            "org_not_active: organization {} is {}; it cannot be switched to",
            org.name,
            org.status
        );
    }
    let detail = format!(
        "kind: {} · role: {} · key epoch: {}",
        org.kind, org.my_role, org.key_epoch
    );
    Ok((org.name, detail))
}
