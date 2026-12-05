use super::*;
use std::time::{Duration, Instant};

/// Log a successful copy and build the wire response. Split out so the
/// success tail stays reachable on headless machines without a clipboard.
pub(super) fn copy_success_response(
    request_id: Option<String>,
    origin: &str,
    host: &str,
    item_id: &str,
    item_name: &str,
    field: &str,
) -> Result<BridgeResponse<serde_json::Value>> {
    info!(
        event = "bridge_copy_success",
        origin = %origin,
        host = %host,
        item_id = %item_id,
        item_name = %item_name,
        field = %field,
        "copied to clipboard"
    );

    Ok(ok(
        request_id,
        "copy_response",
        serde_json::to_value(CopyResponse {
            copied: true,
            clear_after_seconds: None,
        })?,
    ))
}

#[cfg(target_os = "macos")]
pub(super) fn copy_text_to_clipboard(text: &str) -> Result<()> {
    pipe_to_command("pbcopy", &[], text)
}

#[cfg(target_os = "windows")]
pub(super) fn copy_text_to_clipboard(text: &str) -> Result<()> {
    if pipe_to_command("cmd", &["/C", "clip"], text).is_ok() {
        return Ok(());
    }
    pipe_to_command(
        "powershell",
        &["-NoProfile", "-Command", "Set-Clipboard"],
        text,
    )
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(super) fn copy_text_to_clipboard(text: &str) -> Result<()> {
    // Linux / other unix: try wl-copy (Wayland), then xclip/xsel (X11).
    if pipe_to_command("wl-copy", &[], text).is_ok() {
        return Ok(());
    }
    if pipe_to_command("xclip", &["-selection", "clipboard"], text).is_ok() {
        return Ok(());
    }
    if pipe_to_command("xsel", &["--clipboard", "--input"], text).is_ok() {
        return Ok(());
    }

    Err(anyhow!(
        "copy_failed: no supported clipboard command found (try installing wl-clipboard or xclip)"
    ))
}

/// Clipboard tools that block on a dead display can hang indefinitely
/// (xclip/xsel wait on the X selection owner). Bound the wait so a stuck
/// tool fails the copy instead of blocking the CLI forever.
const CLIPBOARD_CMD_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn pipe_to_command(cmd: &str, args: &[&str], text: &str) -> Result<()> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| anyhow!("copy_failed: failed to start {cmd}: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write as _;
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| anyhow!("copy_failed: failed to write stdin for {cmd}: {e}"))?;
    }

    let deadline = Instant::now() + CLIPBOARD_CMD_TIMEOUT;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait(); // reap so no zombie lingers
                return Err(anyhow!(
                    "copy_failed: {cmd} timed out after {}s",
                    CLIPBOARD_CMD_TIMEOUT.as_secs()
                ));
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    if !status.success() {
        return Err(anyhow!("copy_failed: {cmd} exited with {status}"));
    }
    Ok(())
}

pub(super) async fn handle_copy(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    require_authenticated_session(state_dir, &req)?;
    let parsed: CopyPayload =
        serde_json::from_value(req.payload).context("invalid payload for copy")?;

    let require_gesture = gesture_required();

    if require_gesture && !parsed.user_gesture {
        warn!(
            origin = %parsed.origin,
            item_id = %parsed.item_id,
            field = %parsed.field,
            "copy request rejected: user_gesture required but not provided"
        );
        return Err(anyhow!(
            "user_gesture_required: copy must be triggered by explicit user action"
        ));
    }

    let host = origin_to_host(&parsed.origin)?;
    let field = parsed.field.trim().to_ascii_lowercase();

    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    let item_id =
        uuid::Uuid::parse_str(&parsed.item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
    let cred = service
        .get_credential(&item_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to access this credential"
            ));
        }
    }

    if !validate_origin_binding(&host, cred.url.as_deref()) {
        warn!(
            origin = %parsed.origin,
            host = %host,
            cred_url = ?cred.url,
            item_id = %parsed.item_id,
            field = %field,
            "copy request rejected: origin mismatch"
        );
        return Err(anyhow!(
            "origin_mismatch: request origin does not match credential URL"
        ));
    }

    // Clipboard export is its own ruling (`V1-AUTHZ-006`): the copy
    // gate judges the row-matched credential before any field is
    // resolved or decrypted — the same decision the desktop copy
    // command runs, so a "reveal but do not copy" policy bites both
    // faces alike. The gesture above is the user verification for
    // the tier re-auth window (`V1-SEC-003`): record it so a
    // Sensitive-tier copy passes with exactly this request's proof.
    use persona_core::authz::{AuthzContext, AuthzPrincipal};
    service
        .record_operation_verification(persona_core::authz::AuthzAction::Copy)
        .await;
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &item_id,
        )
        .await?;

    let text = match field.as_str() {
        // Custom fields are addressed as `custom:<field-id>` (ids
        // come from get_item_detail's fields[]). Concealed values
        // live only here: copy is their only way out.
        f if f.starts_with("custom:") => {
            let custom_id = f.strip_prefix("custom:").unwrap_or_default();
            let f = service
                .custom_fields(&item_id)
                .await?
                .into_iter()
                .find(|f| f.id == custom_id)
                .ok_or_else(|| anyhow!("not_found: no custom field '{custom_id}'"))?;
            if f.value.trim().is_empty() {
                return Err(anyhow!("not_found: field '{field}' is empty"));
            }
            f.value
        }
        "username" => cred
            .username
            .clone()
            .or_else(|| cred.metadata.get("email").cloned())
            .ok_or_else(|| anyhow!("not_found: username not available"))?,
        "password" => {
            if cred.credential_type != CredentialType::Password {
                return Err(anyhow!("unsupported_credential_type"));
            }
            let data = service
                .get_credential_data(&item_id)
                .await?
                .ok_or_else(|| anyhow!("not_found"))?;
            match data {
                CredentialData::Password(p) => p.password,
                _ => return Err(anyhow!("unsupported_credential_type")),
            }
        }
        "totp" => {
            if cred.credential_type != CredentialType::TwoFactor {
                return Err(anyhow!("unsupported_credential_type"));
            }
            let data = service
                .get_credential_data(&item_id)
                .await?
                .ok_or_else(|| anyhow!("not_found"))?;
            generate_bridge_otp(&data)?.code
        }
        // Card fields are copy-only. There is deliberately no card
        // branch under request_fill's `card` payload for CVV: fill
        // targets page DOM (readable by page scripts), copy targets
        // the clipboard — a 60s-window value the user pastes by hand.
        "card_number" | "cardholder_name" | "expiry_date" | "cvv" => {
            if cred.credential_type != CredentialType::BankCard {
                return Err(anyhow!("unsupported_credential_type"));
            }
            let data = service
                .get_credential_data(&item_id)
                .await?
                .ok_or_else(|| anyhow!("not_found"))?;
            let card = match data {
                CredentialData::BankCard(c) => c,
                _ => return Err(anyhow!("unsupported_credential_type")),
            };
            let text = match field.as_str() {
                "card_number" => card.card_number,
                "cardholder_name" => card.cardholder_name,
                "expiry_date" => card.expiry_date,
                _ => card.cvv,
            };
            if text.trim().is_empty() {
                return Err(anyhow!("not_found: field '{field}' is empty"));
            }
            text
        }
        // API credential secrets are copy-only: machine secrets —
        // copy is their use, and there is no page shape to fill.
        "api_key" | "api_secret" | "token" => {
            if cred.credential_type != CredentialType::ApiKey {
                return Err(anyhow!("unsupported_credential_type"));
            }
            let data = service
                .get_credential_data(&item_id)
                .await?
                .ok_or_else(|| anyhow!("not_found"))?;
            let key = match data {
                CredentialData::ApiKey(k) => k,
                _ => return Err(anyhow!("unsupported_credential_type")),
            };
            let text = match field.as_str() {
                "api_key" => key.api_key,
                "api_secret" => key.api_secret.unwrap_or_default(),
                _ => key.token.unwrap_or_default(),
            };
            if text.trim().is_empty() {
                return Err(anyhow!("not_found: field '{field}' is empty"));
            }
            text
        }
        // SSH: public key is copy-only public material (1Password
        // parity — the thing you paste into authorized_keys).
        // There is deliberately NO private-key arm: the agent
        // signs with it in-process, and no browser workflow
        // should ever lift a private key through the clipboard.
        "ssh_public_key" => {
            if cred.credential_type != CredentialType::SshKey {
                return Err(anyhow!("unsupported_credential_type"));
            }
            let data = service
                .get_credential_data(&item_id)
                .await?
                .ok_or_else(|| anyhow!("not_found"))?;
            let key = match data {
                CredentialData::SshKey(k) => k,
                _ => return Err(anyhow!("unsupported_credential_type")),
            };
            if key.public_key.trim().is_empty() {
                return Err(anyhow!("not_found: field '{field}' is empty"));
            }
            key.public_key
        }
        other => return Err(anyhow!("invalid_payload: unknown field '{other}'")),
    };

    copy_text_to_clipboard(&text)?;

    copy_success_response(
        req.request_id,
        &parsed.origin,
        &host,
        &parsed.item_id,
        &cred.name,
        &field,
    )
}
