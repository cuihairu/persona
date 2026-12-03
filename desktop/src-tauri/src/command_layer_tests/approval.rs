//! Command-layer integration tests — `approval` family.
//!
//! Extracted from the former single-file `command_layer_tests` (LAY-001).
//! Shared fixtures live in `mod.rs`; each file pulls them in via `use super::*`.

use super::*;
use crate::approval::ApprovalKind;

#[tokio::test]
async fn approval_respond_commands_resolve_and_reject_unknown() {
    let app = mock_app();

    // Unknown ids (double click, stale modal) are rejected, never approved.
    let resp = ssh_approval_respond(
        SshApprovalRespondRequest {
            request_id: "ghost".to_string(),
            allow: true,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success);
    assert!(resp.error.unwrap().contains("ghost"));

    let resp = passkey_approval_respond(
        PasskeyApprovalRespondRequest {
            request_id: "ghost".to_string(),
            allow: true,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success);
    assert!(resp.error.unwrap().contains("ghost"));

    // A registered approval resolves through the oneshot with the verdict.
    let ssh_rx = app
        .state::<AppState>()
        .approvals
        .insert_for_test(ApprovalKind::Ssh, "ssh-req");
    let resp = ssh_approval_respond(
        SshApprovalRespondRequest {
            request_id: "ssh-req".to_string(),
            allow: true,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert!(ssh_rx.await.unwrap(), "allow verdict delivered");

    let pk_rx = app
        .state::<AppState>()
        .approvals
        .insert_for_test(ApprovalKind::Passkey, "passkey-req");
    let resp = passkey_approval_respond(
        PasskeyApprovalRespondRequest {
            request_id: "passkey-req".to_string(),
            allow: false,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert!(!pk_rx.await.unwrap(), "deny verdict delivered");

    // Second answer for the same id is "unknown" (already consumed).
    let resp = passkey_approval_respond(
        PasskeyApprovalRespondRequest {
            request_id: "passkey-req".to_string(),
            allow: true,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success, "double answer must not re-deliver");
}

// V1-SESSION-013: the two request kinds are distinguishable at the command
// layer — an id minted for one surface cannot be answered through the other
// surface's respond command (it reports unknown and approves nothing).
#[tokio::test]
async fn respond_commands_refuse_cross_kind_ids() {
    let app = mock_app();

    let ssh_rx = app
        .state::<AppState>()
        .approvals
        .insert_for_test(ApprovalKind::Ssh, "ssh-42");

    let resp = passkey_approval_respond(
        PasskeyApprovalRespondRequest {
            request_id: "ssh-42".to_string(),
            allow: true,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(
        !resp.success,
        "passkey command must refuse an ssh id: {:?}",
        resp.error
    );

    let resp = ssh_approval_respond(
        SshApprovalRespondRequest {
            request_id: "ssh-42".to_string(),
            allow: true,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert!(
        ssh_rx.await.unwrap(),
        "verdict delivered on its own surface"
    );

    // And mirrored: a passkey id is refused by the ssh command.
    let mut pk_rx = app
        .state::<AppState>()
        .approvals
        .insert_for_test(ApprovalKind::Passkey, "passkey-7");
    let resp = ssh_approval_respond(
        SshApprovalRespondRequest {
            request_id: "passkey-7".to_string(),
            allow: true,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success, "ssh command must refuse a passkey id");
    assert!(
        pk_rx.try_recv().is_err(),
        "refused answer delivered nothing"
    );
}
