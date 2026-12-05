//! The Unix socket transport: binding (stale-socket cleanup, owner-only
//! permissions), the accept loop tied to the shutdown signal, and the
//! one-line-in/one-line-out connection handling. Platform concern only —
//! decision logic lives in [`super::wire`] and [`super::sink`].

use super::sink::ask_frontend;
use super::wire::{parse_query, ApprovalDecision};
use crate::approval::{ApprovalKind, ApprovalRegistry};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

/// [`run_passkey_approval_server`] with an injected sink (tests use a fake).
pub async fn run_passkey_approval_server_with<S: super::PasskeyApprovalSink>(
    sink: S,
    registry: ApprovalRegistry,
    service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let path = super::approval_socket_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // A stale socket leftover (from a previous crashed process that never
    // cleaned up) blocks bind; but a live desktop instance listening must not
    // have its socket unconditionally removed (same rule as transport.rs).
    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(err) if path.exists() => {
            if !persona_ssh_agent::transport::is_stale_socket(&path) {
                anyhow::bail!(
                    "approval socket {} already bound by a live process: {err}",
                    path.display()
                );
            }
            std::fs::remove_file(&path)?;
            UnixListener::bind(&path)?
        }
        Err(err) => {
            anyhow::bail!("failed to bind approval socket {}: {err}", path.display())
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Only this user's processes may consult the desktop.
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    tracing::info!("passkey approval socket listening at {}", path.display());
    serve_on(
        listener,
        Arc::new(sink),
        registry.clone(),
        service,
        super::APPROVAL_TIMEOUT,
        shutdown,
    )
    .await?;
    // Normal exit (shutdown signal received): the socket file is removed so
    // bridge-side connect fails immediately instead of hanging on an
    // endpoint nobody will answer.
    let _ = std::fs::remove_file(&path);
    // Drop unanswered approvals: after the sender drops, the bridge's oneshot
    // sees a disconnect and rejects.
    registry.discard_kind(ApprovalKind::Passkey);
    Ok(())
}

/// Accept loop, split out from [`run_passkey_approval_server_with`] so tests
/// can bind their own listener (temp dir, short timeout). Returns when the
/// shutdown signal fires (sender dropped counts as fired).
pub(super) async fn serve_on<S: super::PasskeyApprovalSink>(
    listener: UnixListener,
    sink: Arc<S>,
    registry: ApprovalRegistry,
    service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    timeout: Duration,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    loop {
        let (stream, _addr) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("passkey approval server shutting down");
                return Ok(());
            }
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!("passkey approval accept failed: {e}");
                    continue;
                }
            }
        };
        let sink = sink.clone();
        let registry = registry.clone();
        let service = service.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, &*sink, &registry, &service, timeout).await {
                tracing::debug!("passkey approval connection ended: {e}");
            }
        });
    }
}

/// Serve one bridge connection: read a request line, answer one decision line.
///
/// Generic over the IO type so tests can drive it over an in-memory duplex
/// instead of a real Unix socket.
pub(super) async fn handle_connection<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    K: super::PasskeyApprovalSink,
>(
    stream: S,
    sink: &K,
    registry: &ApprovalRegistry,
    service: &Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    timeout: Duration,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        anyhow::bail!("bridge closed before sending a request");
    }

    let decision = match parse_query(&line) {
        Err(deny) => deny,
        Ok(query) => {
            let unlocked = {
                let guard = service.lock().await;
                guard.as_ref().map(|s| s.is_unlocked()).unwrap_or(false)
            };
            if !unlocked {
                ApprovalDecision::deny("locked")
            } else {
                ask_frontend(sink, registry, query, timeout).await
            }
        }
    };

    // `V1-AUDIT-003`: an expired consent deadline is a verification outcome,
    // so it joins the re-auth lifecycle trace. A locked-vault refusal is a
    // lock ruling, not a verification, and stays out of this family.
    if decision.reason.as_deref() == Some("timeout") {
        if let Some(service) = service.lock().await.as_ref() {
            service
                .log_reauth_timed_out(persona_core::authz::AuthzAction::Use)
                .await;
        }
    }

    let writer = reader.get_mut();
    let mut answer = serde_json::to_string(&decision)?;
    answer.push('\n');
    writer.write_all(answer.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}
