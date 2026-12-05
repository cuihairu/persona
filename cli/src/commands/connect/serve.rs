use super::*;

// -----------------------------------------------------------------------
// serve (DR-1 A2: foreground process + Ctrl-C, no daemonization)
// -----------------------------------------------------------------------

pub(super) async fn serve(
    config: &CliConfig,
    ui: &dyn PromptUi,
    port: u16,
    unix_socket: Option<Option<std::path::PathBuf>>,
    passphrase_env: Option<&str>,
) -> Result<()> {
    // Register SIGTERM at construction time (before starting the listener): any later
    // systemd stop / kill goes through the same graceful-shutdown path, eliminating the
    // window of "default signal kills the process → stale unix socket".
    let shutdown = shutdown_signal()?;
    serve_until(config, ui, port, unix_socket, passphrase_env, shutdown).await
}

/// The production shutdown-signal future. Returns `Ok(())` as soon as either SIGTERM or Ctrl-C fires.
///
/// - **SIGTERM**: `shutdown_signal()` installs the OS handler synchronously at
///   construction time (tokio `signal()`'s `signal_enable` is a construction-time
///   call) — serve() calls this function before starting the listener, so SIGTERM
///   is taken over at any phase of the process; if the signal arrives during
///   unlock, tokio's watch channel buffers the delivery and it is handled as soon
///   as `shutdown.await` resolves (graceful, nothing lost, no leftovers).
/// - **Ctrl-C(SIGINT)**: deliberately kept lazy (registered only at the select's
///   first poll). The console password prompt only clears ECHO, leaving ISIG on —
///   if SIGINT were taken over during the prompt, the user's Ctrl-C would be
///   swallowed by tokio and the prompt could not be canceled. The cost: Ctrl-C
///   during the unlock window still exits by the default behavior and may leave a
///   stale socket, which self-heals on the next start via stale-socket takeover (verified on a real machine).
pub(super) fn shutdown_signal() -> Result<impl std::future::Future<Output = Result<()>>> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        Ok(async move {
            tokio::select! {
                r = tokio::signal::ctrl_c() => r.context("failed to listen for Ctrl-C"),
                _ = term.recv() => Ok(()),
            }
        })
    }
    #[cfg(not(unix))]
    {
        Ok(async {
            tokio::signal::ctrl_c()
                .await
                .context("failed to listen for Ctrl-C")
        })
    }
}

/// The `serve` body, with "wait for the exit signal" parameterized — this is the
/// test seam: production feeds Ctrl-C, tests feed a controllable future, so the
/// full path of unlock → start → print endpoints → stop → cleanup is unit-testable
/// (otherwise serve could only be smoke-tested manually in a real terminal).
pub(super) async fn serve_until<F>(
    config: &CliConfig,
    ui: &dyn PromptUi,
    port: u16,
    unix_socket: Option<Option<std::path::PathBuf>>,
    passphrase_env: Option<&str>,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    let transport = resolve_transport(port, unix_socket)?;
    // Start the listener first, unlock second: health becomes probeable immediately
    // (argon2's seconds-scale unlock delay no longer sits in front of the fleet probe);
    // before unlock completes the data plane honestly reports 503 vault_locked — the
    // same semantics as "vault locked", and the EXTERNAL_INTEGRATION retry discipline
    // (503 backoff-and-retry) already covers that window, so consumers need not know
    // about the "password being typed" intermediate state.
    let slot = std::sync::Arc::new(tokio::sync::Mutex::new(None));
    let handle =
        persona_connect_server::start_connect_server_with_transport(slot.clone(), transport)
            .await?;
    match &handle.socket_path {
        Some(path) => {
            println!(
                "{}",
                format!(
                    "🔌 Connect listener on unix://{} (0600 + uid-checked) — Ctrl-C to stop",
                    path.display()
                )
                .cyan()
                .bold()
            );
            println!(
                "{}",
                format!(
                    "   probe: curl --unix-socket {} http://localhost/api/v1/connect/health",
                    path.display()
                )
                .bright_black()
            );
        }
        None => {
            println!(
                "{}",
                format!(
                    "🔌 Connect listener on http://127.0.0.1:{} — Ctrl-C to stop",
                    handle.port
                )
                .cyan()
                .bold()
            );
        }
    }
    // Unlock (listener already up). On failure: graceful shutdown first (wait for the
    // port/socket to actually release), then re-raise as-is — never leave the
    // half-initialized state of "error exit while the listener is still hanging around".
    let service = match open_unlocked(config, ui, passphrase_env).await {
        Ok(service) => service,
        Err(err) => {
            handle.stop_and_wait().await;
            return Err(err);
        }
    };
    *slot.lock().await = Some(service);

    shutdown.await?;
    // stop_and_wait: wait for the listener task to finish (the serve loop exits and the
    // socket file is deleted). A fire-and-forget stop may lose the cleanup task in the
    // subsequent process-exit race.
    handle.stop_and_wait().await;
    println!("{}", "Connect listener stopped".bright_black());
    Ok(())
}

/// The `serve` flags → transport layer (pure function; unit-test entrypoint).
///
/// - No `--unix-socket` → loopback TCP (`--port`, 0 = OS-assigned);
/// - Bare `--unix-socket` → unix socket, path from [`default_socket_path`];
/// - `--unix-socket <path>` → unix socket, the given path;
/// - `--port` (non-0) together with `--unix-socket` → error (unix has no TCP port;
///   silently ignoring either side would send the caller debugging against the wrong endpoint).
pub(super) fn resolve_transport(
    port: u16,
    unix_socket: Option<Option<std::path::PathBuf>>,
) -> Result<persona_connect_server::ConnectTransport> {
    match unix_socket {
        None => Ok(persona_connect_server::ConnectTransport::Tcp { port }),
        Some(explicit) => {
            if port != 0 {
                anyhow::bail!(
                    "--port cannot be combined with --unix-socket (a unix socket has no TCP port)"
                );
            }
            // Windows: reject before unlocking (fail-fast — demanding the master password
            // first and only then reporting "platform not supported" hides the capability
            // boundary behind interaction). The vault-side start_connect_server_with_transport
            // keeps the same-semantics backstop (any caller may pass Unix; the library must defend itself).
            #[cfg(not(unix))]
            {
                let _ = explicit;
                anyhow::bail!(
                    "unix socket transport is not supported on this platform; \
                     use TCP loopback instead (drop --unix-socket)"
                );
            }
            #[cfg(unix)]
            {
                let path = explicit.unwrap_or_else(default_socket_path);
                Ok(persona_connect_server::ConnectTransport::Unix { path })
            }
        }
    }
}

/// The default path when `--unix-socket` is used bare.
///
/// Prefers `$XDG_RUNTIME_DIR/persona/connect.sock` (the XDG runtime directory is
/// cleaned up on session logout and is 0700 owner-private); when XDG_RUNTIME_DIR is
/// absent (SSH/non-XDG environments, macOS, the Windows fallback branch) it falls
/// back to `~/.persona/connect.sock` (same directory as connect.port, the local
/// location agreed with consumers).
///
/// On Windows there is no production caller (resolve_transport's unix branch is
/// cfg(unix)), but unit tests still verify the fallback shape here (the openclaw
/// real-machine run caught a slash-assertion bug) — a conditional allow instead of
/// cfg-ing it out, preserving the cross-platform shape coverage.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn default_socket_path() -> std::path::PathBuf {
    socket_path_from(dirs::runtime_dir(), dirs::home_dir())
}

/// The pure-function kernel of [`default_socket_path`] (unit-test entrypoint):
/// with a runtime directory → `$runtime/persona/connect.sock`; otherwise
/// `$home/.persona/connect.sock`; with home unavailable as well →
/// `./.persona/connect.sock` (a relative path following cwd, the last fallback).
pub(super) fn socket_path_from(
    runtime_dir: Option<std::path::PathBuf>,
    home_dir: Option<std::path::PathBuf>,
) -> std::path::PathBuf {
    if let Some(runtime) = runtime_dir {
        return runtime.join("persona").join("connect.sock");
    }
    home_dir
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join(".persona")
        .join("connect.sock")
}
