//! The two-step zero-knowledge enrollment ceremonies (MT-CLIENT-002,
//! DR-2/DR-3).
//!
//! - `org confirm <org-id>` is the **invitee's** step (server step 2a,
//!   `POST /orgs/{id}/members/accept`): the CLI shows the fingerprint of the
//!   locally hosted account public key — the anchor the confirming
//!   owner/admin verifies out-of-band — and requires an explicit confirmation
//!   (or `--yes` in non-interactive mode) before the accept is sent. **Fail
//!   closed**: when the fingerprint cannot be shown (no local account key) or
//!   the membership state does not allow accepting, the command refuses.
//! - `org confirm-member <org-id> --member <account> --public-key <key>` is
//!   the **owner/admin** step (server step 2b, `PUT .../members/{id}/confirm`):
//!   the invitee's public key (verified out-of-band) is pasted in, the CLI
//!   shows its fingerprint for a last check, seals the local `org_key` to it,
//!   and uploads the envelope. The `org_key` never leaves the local
//!   `MultiVaultRegistry`; the server stores only ciphertext.

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use colored::Colorize;
use persona_core::multi_vault::{
    MultiVaultRegistry, OrgApiClient, OrgDetail, OrgMember, VaultTarget,
};

use super::{connect, fingerprint};
use crate::commands::sync::session;
use crate::config::CliConfig;
use crate::utils::prompt::PromptUi;

/// The invitee's confirmation step: verify the org + the hosted-key
/// fingerprint, then accept the invitation.
pub(crate) async fn confirm(
    config: &CliConfig,
    org_id: &str,
    yes: bool,
    ui: &dyn PromptUi,
) -> Result<()> {
    let conn = connect::resolve_org_connection(config).await?;
    let client = connect::client_for(&conn)?;
    confirm_with_client(&client, config, org_id, yes, ui).await
}

/// The invitee ceremony body with the server client injected (testable
/// without the OS keyring).
pub(crate) async fn confirm_with_client(
    client: &OrgApiClient,
    config: &CliConfig,
    org_id: &str,
    yes: bool,
    ui: &dyn PromptUi,
) -> Result<()> {
    let target = VaultTarget::org(org_id.trim())?;
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };

    let org = client.get_org(&org_id).await.map_err(connect::http_error)?;
    match org.my_status.as_str() {
        // Idempotent re-run: the membership is already where the ceremony
        // would take it; report the truth instead of redoing a write.
        "confirmed" => {
            println!(
                "{} Membership in {} ({}) is already confirmed.",
                "ℹ️".blue(),
                org.name.bright_cyan(),
                org.id
            );
            return Ok(());
        }
        "accepted" => {
            println!(
                "{} The invitation to {} ({}) is already accepted; waiting for an owner/admin to confirm it.",
                "ℹ️".blue(),
                org.name.bright_cyan(),
                org.id
            );
            return Ok(());
        }
        "invited" => {}
        other => bail!(
            "org_membership_state_unexpected: membership status {other:?} cannot accept an invitation"
        ),
    }

    // The fingerprint anchor: the locally hosted account public key. If it
    // cannot be shown, the ceremony refuses — accepting without an anchor
    // would hand the confirmer nothing to verify.
    let db = fingerprint::open_db(config).await?;
    let (account_id, public_key) = fingerprint::account_public_key(&db, config).await?;
    let fingerprint = fingerprint::fingerprint(&public_key);

    println!("{}", "🤝 Confirm organization membership".cyan().bold());
    println!("  organization: {} ({})", org.name.bright_cyan(), org.id);
    println!("  kind:         {}", org.kind);
    println!("  role:         {}", org.my_role);
    println!("  account:      {account_id}");
    println!(
        "  your account public-key fingerprint:\n    {}",
        fingerprint.yellow().bold()
    );
    println!(
        "{}",
        "  Read this fingerprint to the org owner/admin out-of-band — they verify it \
         before sealing your org vault key. Only proceed if the org above is the one you expect."
            .bright_black()
    );

    if !yes && !ui.confirm("Accept the invitation to this organization?", false)? {
        println!("{}", "Confirmation cancelled.".yellow());
        return Ok(());
    }

    client
        .accept_invite(&org_id)
        .await
        .map_err(connect::http_error)?;
    println!(
        "{} Accepted the invitation to {} ({}) — an owner/admin can now confirm your membership.",
        "✓".green().bold(),
        org.name.bright_green().bold(),
        org.id
    );
    Ok(())
}

/// The owner/admin's confirmation step: seal the local org_key envelope to
/// the (out-of-band verified) invitee public key and upload it.
pub(crate) async fn confirm_member(
    config: &CliConfig,
    org_id: &str,
    member_account_id: &str,
    public_key_raw: &str,
    yes: bool,
    ui: &dyn PromptUi,
) -> Result<()> {
    let target = VaultTarget::org(org_id.trim())?;
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };
    let member_account_id = member_account_id.trim();
    if member_account_id.is_empty() {
        bail!("--member must not be empty");
    }
    let member_key = fingerprint::parse_public_key(public_key_raw)?;

    let conn = connect::resolve_org_connection(config).await?;
    let client = connect::client_for(&conn)?;

    // Verify the org and the member state before touching any key material.
    let (org, member) = verify_member_for_confirmation(&client, &org_id, member_account_id).await?;
    let member = &member;

    // The org key material: unlock, open the account keypair, mount the org
    // vaults. A stale envelope (rotated org_key awaiting re-envelope) refuses
    // via the registry's forward-secrecy gate — never seal with a superseded key.
    let service = session::open_unlocked(config, ui).await?;
    let db = fingerprint::open_db(config).await?;
    let binding = fingerprint::account_binding(&db, config).await?;
    let keypair = service
        .open_account_keypair(&binding.account_id)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to open the account keypair: {e}"))?
        .ok_or_else(|| {
            anyhow!("org_no_account_key: the account keypair is not initialized on this device")
        })?;
    let mut registry = MultiVaultRegistry::new(&binding.account_id)?;
    client
        .mount_joined_orgs(&mut registry, keypair.secret_bytes())
        .await
        .map_err(connect::http_error)?;
    let org_key = registry
        .org_key_for_sync(&VaultTarget::Org {
            org_id: org_id.clone(),
        })?
        .ok_or_else(|| anyhow!("org_vault_unavailable: org vault {org_id} is not mounted"))?;

    let envelope = persona_core::sync::envelope::seal_group_key(org_key, &member_key)?;
    let fingerprint = fingerprint::fingerprint(&member_key);

    println!("{}", "🔏 Confirm organization member".cyan().bold());
    println!("  organization: {} ({})", org.name.bright_cyan(), org.id);
    println!(
        "  member:       {} ({})",
        member.username.bright_cyan(),
        member.account_id
    );
    println!("  role:         {}", member.role);
    println!(
        "  member public-key fingerprint:\n    {}",
        fingerprint.yellow().bold()
    );
    println!(
        "{}",
        "  Verify this fingerprint against the value the member read out-of-band. \
         A mismatch means the key was swapped — cancel and investigate."
            .bright_black()
    );

    if !yes
        && !ui.confirm(
            "Seal the org vault key to this member's public key and confirm their membership?",
            false,
        )?
    {
        println!("{}", "Confirmation cancelled.".yellow());
        return Ok(());
    }

    client
        .confirm_member(&org_id, member_account_id, &B64.encode(&envelope))
        .await
        .map_err(connect::http_error)?;
    println!(
        "{} Confirmed {} as a member of {} ({}).",
        "✓".green().bold(),
        member.username.bright_green().bold(),
        org.name.bright_green().bold(),
        org.id
    );
    Ok(())
}

/// The owner/admin verification gate before any key material is touched: the
/// caller must be a **confirmed** owner/admin of the org, and the target
/// member must have **accepted** their invitation. Any deviation refuses —
/// sealing an envelope for the wrong member or without their consent is a
/// zero-knowledge violation.
pub(crate) async fn verify_member_for_confirmation(
    client: &OrgApiClient,
    org_id: &str,
    member_account_id: &str,
) -> Result<(OrgDetail, OrgMember)> {
    let org = client.get_org(org_id).await.map_err(connect::http_error)?;
    if !matches!(org.my_role.as_str(), "owner" | "admin") {
        bail!(
            "org_forbidden: confirming a member requires an owner or admin role (yours: {})",
            org.my_role
        );
    }
    if org.my_status != "confirmed" {
        bail!(
            "org_membership_not_confirmed: your membership in {} is {}; only confirmed members manage enrollment",
            org.name,
            org.my_status
        );
    }
    let members = client
        .list_members(org_id)
        .await
        .map_err(connect::http_error)?;
    let member = members
        .into_iter()
        .find(|m| m.account_id == member_account_id)
        .ok_or_else(|| {
            anyhow!("org_member_not_found: {member_account_id} is not a member of {org_id}")
        })?;
    if member.status != "accepted" {
        bail!(
            "org_member_not_accepted: {} has status {}; they must accept the invitation first (`persona org confirm {org_id}` on their device)",
            member.username,
            member.status
        );
    }
    Ok((org, member))
}
