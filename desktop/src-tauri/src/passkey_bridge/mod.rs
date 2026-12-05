//! Desktop-side approval server for bridge passkey requests.
//!
//! `persona bridge` connects to a local Unix socket
//! (`agent_state_dir()/passkey-approval.sock`) for every gated passkey
//! request; this module answers those connections. The wire protocol is one
//! JSON line per direction, one request per connection (see
//! docs/BRIDGE_PROTOCOL.md, "Desktop approval"):
//!
//! ```text
//! {"v":1,"op":"passkey_assert","origin":"https://…","item_id":"…"}
//! -> {"approved":true} | {"approved":false,"reason":"locked"}
//! ```
//!
//! Unlocked sessions escalate to the GUI (`persona://passkey-approval`
//! event answered by the `passkey_approval_respond` command) through the
//! same registry primitive as the SSH approval (`crate::approval`): one
//! map, kind-namespaced ids, exactly-once consumption, uniform deny on
//! timeout and cancel. A locked/absent vault answers `locked`
//! directly — the bridge treats any denial as a hard stop for the request.
//!
//! Unix-only: the socket concept does not exist on Windows, where the
//! bridge's `require` mode fails closed and `auto` falls back to the
//! gesture gate.
//!
//! Layout: [`wire`] holds the request/decision line types and the op gate,
//! [`sink`] hands the pending approval to the GUI (frontend interaction),
//! [`server`] owns the Unix socket transport (bind, accept loop, line IO),
//! and [`tests`] carries the regression suite. The public entry points and
//! the platform split (Unix server vs the Windows fail-closed stub) stay
//! here so `crate::passkey_bridge::X` paths are unchanged.

#[cfg(unix)]
use crate::approval::ApprovalRegistry;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tauri::Runtime;

#[cfg(unix)]
mod server;
#[cfg(unix)]
mod sink;
#[cfg(all(test, unix))]
mod tests;
#[cfg(unix)]
mod wire;

#[cfg(unix)]
pub use server::run_passkey_approval_server_with;
#[cfg(unix)]
pub use sink::{PasskeyApprovalSink, TauriApprovalSink};
#[cfg(unix)]
pub use wire::{ApprovalDecision, BridgeApprovalQuery};

/// Socket filename under the agent state dir, matching the bridge's default.
pub const APPROVAL_SOCKET_NAME: &str = "passkey-approval.sock";

/// How long a popped-up approval may sit unanswered. Must stay below the
/// bridge's client-side timeout (150 s) so the desktop always answers first.
pub const APPROVAL_TIMEOUT: Duration = crate::approval::APPROVAL_TIMEOUT;

/// Socket path under the agent state dir (same rule as the bridge's default).
pub fn approval_socket_path() -> PathBuf {
    crate::commands::agent_state_dir().join(APPROVAL_SOCKET_NAME)
}

/// Bind the approval socket and serve bridge connections until shut down.
///
/// Spawned from `main` setup: it runs whether or not the vault is unlocked,
/// because locked sessions answer `locked` instead of bubbling to the GUI.
/// Shutdown path: as soon as `shutdown` signals (or the sender is dropped),
/// exit the accept loop, remove the socket file, and drop unanswered
/// approvals — toggling passkeys off in the workspace takes effect immediately.
#[cfg(unix)]
pub async fn run_passkey_approval_server<R: Runtime>(
    app: tauri::AppHandle<R>,
    registry: ApprovalRegistry,
    service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let sink = TauriApprovalSink::new(app);
    run_passkey_approval_server_with(sink, registry, service, shutdown).await
}

/// Windows stub: the approval server speaks Unix domain sockets, which do
/// not exist here. Failing the spawn is the safe direction — the browser
/// bridge cannot connect, so every approval fails closed (`require` mode)
/// or falls back to its own gesture gate (`auto`). The maybe_start caller
/// logs this error and leaves `passkey_server_started` unset.
#[cfg(not(unix))]
pub async fn run_passkey_approval_server<R: Runtime>(
    _app: tauri::AppHandle<R>,
    _registry: crate::approval::ApprovalRegistry,
    _service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    _shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    anyhow::bail!(
        "passkey approval server requires a Unix domain socket transport; \
         not available on Windows yet (passkeys feature will fail closed)"
    )
}
