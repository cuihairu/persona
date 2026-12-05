//! The approval wire face: the request line sent by the bridge, the
//! decision line answered by the desktop, and the op gate that decides
//! which operations may reach the GUI at all (see `docs/BRIDGE_PROTOCOL.md`,
//! "Desktop approval").

use serde::{Deserialize, Serialize};

/// One line sent by the bridge (mirrors `bridge.rs` DesktopApprovalRequest).
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct BridgeApprovalQuery {
    pub v: u8,
    pub op: String,
    #[serde(default)]
    pub rp_id: Option<String>,
    pub origin: String,
    #[serde(default)]
    pub user_name: Option<String>,
    #[serde(default)]
    pub item_id: Option<String>,
}

/// One line answered by the desktop (mirrors `bridge.rs` DesktopApprovalResponse).
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalDecision {
    pub approved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ApprovalDecision {
    pub fn approve() -> Self {
        Self {
            approved: true,
            reason: None,
        }
    }

    pub fn deny(reason: &str) -> Self {
        Self {
            approved: false,
            reason: Some(reason.to_string()),
        }
    }
}

/// Validate one bridge request line; `Err` is the decision to send back.
pub(super) fn parse_query(line: &str) -> Result<BridgeApprovalQuery, ApprovalDecision> {
    let query: BridgeApprovalQuery =
        serde_json::from_str(line).map_err(|_| ApprovalDecision::deny("unsupported"))?;
    if query.v != 1 {
        return Err(ApprovalDecision::deny("unsupported"));
    }
    // passkey_list (including the provider variant) is not let through:
    // enumeration is not sensitive, and its presence here is a protocol
    // misuse — deny as unsupported rather than approve. Provider
    // assertion shares the gate with extension assertion — the op name is
    // passed through to the prompt so the user can tell the source apart (P4.4).
    // credential_save (bridge protocol v4): the second consent line for a
    // plugin saving/updating a login, under the same gate semantics as
    // passkey writes. credential_edit (bridge protocol v9, EXT-1P-051):
    // the same consent line for the popup's full-field item edit.
    // credential_create (bridge protocol v10, EXT-1P-052): the same
    // consent line for the popup's any-kind item create — separate ops so
    // the prompt can name the actual action.
    if query.op != "passkey_create"
        && query.op != "passkey_assert"
        && query.op != "passkey_credential_provider_assert"
        && query.op != "credential_save"
        && query.op != "credential_edit"
        && query.op != "credential_create"
    {
        return Err(ApprovalDecision::deny("unsupported"));
    }
    Ok(query)
}
