//! The approval-request face: handing a pending passkey approval to the
//! GUI and mapping the outcome back onto wire reasons. The sink trait
//! abstracts the emit so tests can capture payloads without spinning up a
//! Tauri app (whose mock runtime poisons the test's tokio reactor).

use super::wire::{ApprovalDecision, BridgeApprovalQuery};
use crate::approval::{ApprovalKind, ApprovalOutcome, ApprovalRegistry};
use crate::types::PasskeyApprovalRequest;
use std::time::Duration;
use tauri::{Emitter, Runtime};

/// How the server hands a pending approval to the GUI.
pub trait PasskeyApprovalSink: Send + Sync + 'static {
    fn emit_request(&self, payload: &PasskeyApprovalRequest) -> anyhow::Result<()>;
}

/// Production sink: emits `persona://passkey-approval` to the frontend.
pub struct TauriApprovalSink<R: Runtime> {
    app: tauri::AppHandle<R>,
}

impl<R: Runtime> TauriApprovalSink<R> {
    pub fn new(app: tauri::AppHandle<R>) -> Self {
        Self { app }
    }
}

impl<R: Runtime> PasskeyApprovalSink for TauriApprovalSink<R> {
    fn emit_request(&self, payload: &PasskeyApprovalRequest) -> anyhow::Result<()> {
        self.app
            .emit("persona://passkey-approval", payload)
            .map_err(|e| anyhow::anyhow!("failed to emit approval event: {e}"))
    }
}

/// Delegate the consent decision to the GUI through the shared
/// [`ApprovalRegistry`]: it mints the `passkey-N` id, the sink emits the
/// event, and the outcome maps back onto the wire reasons (deadline
/// expires as `"timeout"`, everything else not-allowed is `"denied"`).
pub(super) async fn ask_frontend<K: PasskeyApprovalSink>(
    sink: &K,
    registry: &ApprovalRegistry,
    query: BridgeApprovalQuery,
    timeout: Duration,
) -> ApprovalDecision {
    let payload_for = |request_id: &str| PasskeyApprovalRequest {
        request_id: request_id.to_string(),
        operation: query.op.clone(),
        rp_id: query.rp_id.clone(),
        origin: query.origin.clone(),
        user_name: query.user_name.clone(),
        item_id: query.item_id.clone(),
    };
    let outcome = registry
        .request(ApprovalKind::Passkey, timeout, |id| {
            sink.emit_request(&payload_for(id))
        })
        .await;
    match outcome {
        Ok(ApprovalOutcome::Allowed) => ApprovalDecision::approve(),
        // explicit deny, dropped responder (app teardown / stop path) — deny
        Ok(ApprovalOutcome::Denied) => ApprovalDecision::deny("denied"),
        Ok(ApprovalOutcome::TimedOut) => ApprovalDecision::deny("timeout"),
        Err(e) => {
            tracing::warn!("failed to emit passkey approval event: {e}");
            ApprovalDecision::deny("denied")
        }
    }
}
