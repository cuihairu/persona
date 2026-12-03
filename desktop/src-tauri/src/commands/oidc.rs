//! OIDC management commands (docs/design/oidc-provider.md): the desktop is
//! the operator's console for third-party login requests. `oidc_pending`
//! polls the queue; `oidc_decide` posts the NM-bound decision — an approve
//! MUST carry the number-matching evidence (txid + signed receipt) the
//! server cross-checks against the relay (challenge approved + requested by
//! this very device). The browser-facing part ends at the code hop: the
//! one-time code in the response is handed to the polling page via the
//! redirect URL, never stored server-side.
//!
//! Credentials never cross the command boundary: server URL + bearer come
//! from `sync_server_creds_for`; the frontend passes intent only.

use serde_json::Value;
use tauri::{command, State};

use crate::types::*;
use persona_core::auth::oidc::{OidcDecisionOutcome, OidcManagementClient, OidcPendingItem};

use super::{require_unlocked, sync_server_creds_for};

struct OidcEnv {
    client: OidcManagementClient,
    bearer: String,
}

async fn oidc_env(state: &State<'_, AppState>) -> Result<OidcEnv, String> {
    let (server_url, bearer) = sync_server_creds_for(state).await?;
    let client = OidcManagementClient::new(&server_url)
        .map_err(|e| format!("Invalid sync server configuration: {e}"))?;
    Ok(OidcEnv { client, bearer })
}

/// GET pending authorizations (the operator's queue). `account_id` narrows
/// to one account; `None` lists every pending request.
#[command]
pub async fn oidc_pending(
    account_id: Option<String>,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<Vec<OidcPendingItem>>, String> {
    let env = ok_or_error_response!(oidc_env(&state).await);
    match env.client.pending(&env.bearer, account_id.as_deref()).await {
        Ok(pending) => Ok(ApiResponse::success(pending)),
        Err(e) => Ok(ApiResponse::error(format!(
            "Pending queue fetch failed: {e}"
        ))),
    }
}

/// POST the decision for one pending authorization. An `approve` must carry
/// the number-matching evidence: the challenge txid this device created and
/// the signed receipt fetched from `nm_status` after the phone approved.
#[command]
pub async fn oidc_decide(
    authorization_id: String,
    decision: String,
    nm_txid: Option<String>,
    nm_receipt: Option<Value>,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<OidcDecisionOutcome>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    if decision != "approve" && decision != "deny" {
        return Ok(ApiResponse::error(
            "decision must be approve or deny".to_string(),
        ));
    }
    let env = ok_or_error_response!(oidc_env(&state).await);
    // The server enforces the same rule; failing fast here keeps the UI
    // flow honest (an approval without evidence is never even attempted).
    if decision == "approve" && (nm_txid.is_none() || nm_receipt.is_none()) {
        return Ok(ApiResponse::error(
            "approve requires the number-matching txid and receipt".to_string(),
        ));
    }
    match env
        .client
        .decide(
            &env.bearer,
            &authorization_id,
            &decision,
            nm_txid.as_deref(),
            nm_receipt,
        )
        .await
    {
        Ok(outcome) => Ok(ApiResponse::success(outcome)),
        Err(e) => Ok(ApiResponse::error(format!("Decision failed: {e}"))),
    }
}
