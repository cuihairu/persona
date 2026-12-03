//! Signature approval abstraction.
//!
//! The agent itself must stay UI-free: approval can come from a terminal
//! (CLI daemon), a desktop modal window, or a mobile biometric sheet.
//! [`ApprovalHandler`] is the seam between the signing policy and whatever
//! user interaction the host application provides.

use anyhow::Result;
use async_trait::async_trait;

/// A pending signature-approval request.
#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    /// Credential UUID backing the key
    pub key_id: String,
    /// Short public-key fingerprint for display (e.g. "SHA256:abcd1234…")
    pub fingerprint: String,
    /// Operation being approved (currently always "sign")
    pub operation: String,
    /// Target host, when known
    pub peer: Option<String>,
    /// Why confirmation was triggered (policy / unknown host / …)
    pub reason: String,
    /// Complete prompt text (used by terminal handlers)
    pub prompt: String,
}

/// Decide whether an agent operation may proceed.
///
/// Implementations must eventually return — a UI that abandons the request
/// should resolve to `Ok(false)` rather than hang the agent connection.
#[async_trait]
pub trait ApprovalHandler: Send + Sync {
    async fn confirm(&self, request: &ApprovalRequest) -> Result<bool>;
}

/// Default terminal implementation: blocking `/dev/tty` (stdin/stdout
/// fallback) prompt. Used by the CLI daemon unchanged.
pub struct TtyApprovalHandler;

#[async_trait]
impl ApprovalHandler for TtyApprovalHandler {
    async fn confirm(&self, request: &ApprovalRequest) -> Result<bool> {
        // prompt_confirm_blocking is blocking I/O on a tty; keep it off the
        // async reactor's core threads.
        let prompt = request.prompt.clone();
        tokio::task::spawn_blocking(move || crate::daemon::prompt_confirm_blocking(&prompt))
            .await
            .map_err(|e| anyhow::anyhow!("approval task panicked: {}", e))?
    }
}

/// Handler that auto-denies (used when no interactive UI exists).
pub struct DenyAllApprovalHandler;

#[async_trait]
impl ApprovalHandler for DenyAllApprovalHandler {
    async fn confirm(&self, request: &ApprovalRequest) -> Result<bool> {
        tracing::warn!(
            "signature request auto-denied (no approval UI): {}",
            request.reason
        );
        Ok(false)
    }
}

/// Build the display fingerprint for a key's public blob.
pub fn fingerprint_for_blob(public_blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(public_blob);
    let hex: String = digest
        .iter()
        .take(8)
        .map(|b| format!("{:02x}", b))
        .collect();
    format!("SHA256:{}", hex)
}

// ---- Desktop approval bridge, client side (A5/S16) ----
//
// The standalone daemon (`persona ssh agent`) has no UI of its own; when a
// desktop app is running it owns the approval modal. The client connects to
// the desktop's approval socket (one JSON line per direction, one request
// per connection):
//
// ```text
// {"v":1,"op":"ssh_sign","key_id":"…","fingerprint":"…","peer":"…","reason":"…"}
// -> {"approved":true} | {"approved":false,"reason":"locked"|"denied"|"timeout"}
// ```
//
// Unix-only: the desktop side binds a Unix domain socket (Windows keeps the
// pure terminal handler — the desktop fail-closes its own server there too).

/// Socket filename under the agent state dir where the desktop listens for
/// SSH signing approvals (desktop side:
/// `desktop/src-tauri/src/ssh_approval_server.rs`, same name).
#[cfg(unix)]
pub const DESKTOP_APPROVAL_SOCKET_NAME: &str = "ssh-approval.sock";

/// When this env var holds the desktop approval socket path, the standalone
/// daemon's confirmations ride the desktop modal (`AutoApprovalHandler`);
/// unset/empty keeps the pure terminal prompt.
pub const DESKTOP_APPROVAL_SOCKET_ENV: &str = "PERSONA_AGENT_APPROVAL_SOCKET";

/// How long the client waits for the desktop's answer. Equals the desktop's
/// own answer deadline (both 120 s): normally the desktop denies first at
/// its deadline, and this backstop covers a desktop that died mid-request.
pub const DESKTOP_APPROVAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// One line answered by the desktop (mirrors the desktop's wire struct).
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
pub struct DesktopApprovalDecision {
    pub approved: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Client half of the desktop approval bridge: `try_confirm` returns
/// `None` when no desktop is reachable so the caller can fall back to the
/// terminal; every desktop-present ending (explicit deny, malformed answer,
/// silence past the deadline, broken transport) is a fail-closed denial.
#[cfg(unix)]
pub struct DesktopApprovalClient {
    socket_path: std::path::PathBuf,
    timeout: std::time::Duration,
}

/// Windows stub: the desktop side binds a Unix domain socket, so there is no
/// bridge to attach to yet (a named-pipe transport would be its own surface).
/// `AutoApprovalHandler` keeps its shape and is always pure terminal here.
#[cfg(not(unix))]
pub struct DesktopApprovalClient;

#[cfg(not(unix))]
impl DesktopApprovalClient {
    pub fn new(_socket_path: std::path::PathBuf) -> Self {
        Self
    }

    /// Always absent on Windows: the caller falls back to the terminal.
    pub async fn try_confirm(&self, _request: &ApprovalRequest) -> Result<Option<bool>> {
        Ok(None)
    }
}

#[cfg(unix)]
impl DesktopApprovalClient {
    pub fn new(socket_path: std::path::PathBuf) -> Self {
        Self {
            socket_path,
            timeout: DESKTOP_APPROVAL_TIMEOUT,
        }
    }

    /// Override the answer deadline (unit tests use a short one).
    #[cfg(test)]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Ask the desktop. `Ok(None)` = desktop absent (socket missing /
    /// refused / unusable): fall back. `Ok(Some(bool))` = the desktop's
    /// decision (absence of a timely answer is `Some(false)`).
    pub async fn try_confirm(&self, request: &ApprovalRequest) -> Result<Option<bool>> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let stream = match tokio::net::UnixStream::connect(&self.socket_path).await {
            Ok(stream) => stream,
            Err(err) => {
                tracing::debug!(
                    "desktop approval socket unreachable ({}): {}",
                    self.socket_path.display(),
                    err
                );
                return Ok(None);
            }
        };

        let query = serde_json::json!({
            "v": 1,
            "op": "ssh_sign",
            "key_id": request.key_id,
            "fingerprint": request.fingerprint,
            "peer": request.peer,
            "reason": request.reason,
        });
        let mut line = serde_json::to_string(&query)?;
        line.push('\n');

        let answer = tokio::time::timeout(self.timeout, async {
            let mut stream = stream;
            stream.write_all(line.as_bytes()).await?;
            stream.flush().await?;
            let mut reader = BufReader::new(stream);
            let mut answer = String::new();
            reader.read_line(&mut answer).await?;
            Ok::<_, std::io::Error>(answer)
        })
        .await;

        match answer {
            // The desktop owns the dialog; if it went silent (killed between
            // bind and answer) the request must not hang the agent.
            Err(_elapsed) => {
                tracing::warn!("desktop approval timed out; denying");
                Ok(Some(false))
            }
            Ok(Err(err)) => {
                tracing::warn!("desktop approval transport failed: {err}; denying");
                Ok(Some(false))
            }
            Ok(Ok(line)) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    // EOF (the desktop died between bind and answer): same
                    // fail-closed treatment as any other transport failure.
                    tracing::warn!("desktop approval closed without an answer; denying");
                    return Ok(Some(false));
                }
                let decision: DesktopApprovalDecision = serde_json::from_str(trimmed)
                    .map_err(|e| anyhow::anyhow!("malformed desktop approval answer: {e}"))?;
                Ok(Some(decision.approved))
            }
        }
    }
}

/// The standalone daemon's default handler: desktop modal when the desktop
/// approval socket is configured and up, terminal prompt otherwise. This is
/// what makes a CLI-launched agent pop to the desktop (A5) without changing
/// the plain-terminal workflow when no desktop is running.
pub struct AutoApprovalHandler {
    desktop: Option<DesktopApprovalClient>,
}

impl AutoApprovalHandler {
    /// Desktop client from [`DESKTOP_APPROVAL_SOCKET_ENV`] (unset/empty ->
    /// pure terminal). Non-Unix has no desktop socket bridge: pure terminal.
    pub fn from_env() -> Self {
        #[cfg(unix)]
        {
            let desktop = std::env::var(DESKTOP_APPROVAL_SOCKET_ENV)
                .ok()
                .filter(|p| !p.is_empty())
                .map(std::path::PathBuf::from)
                .map(DesktopApprovalClient::new);
            Self { desktop }
        }
        #[cfg(not(unix))]
        {
            Self { desktop: None }
        }
    }

    /// Injected socket path (tests / hosts that must not read env).
    pub fn with_desktop_socket(socket_path: std::path::PathBuf) -> Self {
        #[cfg(unix)]
        {
            Self {
                desktop: Some(DesktopApprovalClient::new(socket_path)),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = socket_path;
            Self { desktop: None }
        }
    }
}

#[async_trait]
impl ApprovalHandler for AutoApprovalHandler {
    async fn confirm(&self, request: &ApprovalRequest) -> Result<bool> {
        if let Some(client) = &self.desktop {
            if let Some(decision) = client.try_confirm(request).await? {
                return Ok(decision);
            }
        }
        TtyApprovalHandler.confirm(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn deny_all_handler_denies() {
        let req = ApprovalRequest {
            key_id: "k".to_string(),
            fingerprint: "SHA256:x".to_string(),
            operation: "sign".to_string(),
            peer: Some("example.com".to_string()),
            reason: "policy".to_string(),
            prompt: "allow?".to_string(),
        };
        assert!(!DenyAllApprovalHandler.confirm(&req).await.unwrap());
    }

    #[test]
    fn fingerprint_is_stable_and_prefixed() {
        let fp = fingerprint_for_blob(b"blob");
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(fp, fingerprint_for_blob(b"blob"));
        assert_ne!(fp, fingerprint_for_blob(b"other"));
    }

    /// The full body of `TtyApprovalHandler::confirm` (spawn_blocking
    /// orchestration + join error mapping + decision pass-through) on a
    /// deterministic path in an environment without a tty: /dev/tty cannot
    /// be opened -> stdin fallback -> EOF -> empty line -> deny.
    #[cfg(unix)]
    #[tokio::test]
    async fn tty_handler_without_tty_surfaces_stdin_eof_as_deny() {
        // On a dev machine with a controlling terminal:
        // prompt_confirm_blocking prefers opening /dev/tty and blocks
        // waiting for keyboard input -- skip, to avoid hanging an
        // interactive session (see the daemon.rs module docs: that path
        // needs a real terminal). The CI coverage container and headless
        // environments have no /dev/tty, so the test runs there in full.
        if std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok()
        {
            return;
        }
        // stdin is redirected to /dev/null no matter how the tests are
        // launched: read_line hits a deterministic EOF ->
        // stdin_confirm_from_line("") -> false. No other test in the suite
        // reads stdin, so the process-wide dup2 is harmless.
        use std::os::unix::io::AsRawFd;
        let devnull = std::fs::File::open("/dev/null").expect("open /dev/null");
        unsafe { libc::dup2(devnull.as_raw_fd(), 0) };

        let req = ApprovalRequest {
            key_id: "k".to_string(),
            fingerprint: "SHA256:x".to_string(),
            operation: "sign".to_string(),
            peer: None,
            reason: "policy".to_string(),
            prompt: "approve? [y/N]".to_string(),
        };
        let decision = TtyApprovalHandler
            .confirm(&req)
            .await
            .expect("spawn_blocking join must not fail");
        assert!(!decision, "stdin EOF must deny");
    }

    // ---- Desktop approval bridge client (A5) ----

    /// One-connection stub of the desktop approval server: reads the request
    /// line, then applies `answer` (send a line / stay silent / hang up).
    /// The listener binds synchronously (so the client can connect the
    /// moment this returns) but serving runs as a task: the stub blocks on
    /// accept/read_line, which only the client's traffic unblocks — awaiting
    /// it inline would deadlock the test. Await the handle after the client
    /// finished to run the wire-format assertions.
    #[cfg(unix)]
    fn stub_desktop_server(
        dir: &std::path::Path,
        answer: DesktopStubAnswer,
    ) -> (std::path::PathBuf, tokio::task::JoinHandle<()>) {
        let path = dir.join(DESKTOP_APPROVAL_SOCKET_NAME);
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            use tokio::io::AsyncBufReadExt;
            let mut reader = tokio::io::BufReader::new(stream);
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "client must send a request line");
            let query: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(query["v"], 1);
            assert_eq!(query["op"], "ssh_sign");
            assert_eq!(query["key_id"], "k");
            assert_eq!(query["fingerprint"], "SHA256:x");
            assert_eq!(query["peer"], "example.com");
            assert_eq!(query["reason"], "policy");
            match answer {
                DesktopStubAnswer::Allow => {
                    use tokio::io::AsyncWriteExt;
                    reader
                        .get_mut()
                        .write_all(b"{\"approved\":true}\n")
                        .await
                        .unwrap();
                }
                DesktopStubAnswer::Deny => {
                    use tokio::io::AsyncWriteExt;
                    reader
                        .get_mut()
                        .write_all(b"{\"approved\":false,\"reason\":\"denied\"}\n")
                        .await
                        .unwrap();
                }
                DesktopStubAnswer::Silent => {
                    // Hold the connection open so the client hits ITS OWN
                    // deadline — dropping the stream here would surface as EOF,
                    // which the client fails closed on instead of reading as
                    // silence. The 80ms test deadline always wins this race.
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            }
            drop(reader); // hang up unless the silent arm holds nothing either
        });
        (path, server)
    }

    #[cfg(unix)]
    enum DesktopStubAnswer {
        Allow,
        Deny,
        Silent,
    }

    #[cfg(unix)]
    fn desktop_request() -> ApprovalRequest {
        ApprovalRequest {
            key_id: "k".to_string(),
            fingerprint: "SHA256:x".to_string(),
            operation: "sign".to_string(),
            peer: Some("example.com".to_string()),
            reason: "policy".to_string(),
            prompt: "unused by the desktop path".to_string(),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn desktop_client_delivers_allow_and_deny() {
        for (answer, expected) in [
            (DesktopStubAnswer::Allow, true),
            (DesktopStubAnswer::Deny, false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (path, server) = stub_desktop_server(dir.path(), answer);
            let client = DesktopApprovalClient::new(path);
            let decision = client
                .try_confirm(&desktop_request())
                .await
                .expect("desktop present must answer Some");
            assert_eq!(decision, Some(expected));
            server.await.unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn desktop_client_denies_on_silence_past_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _server) = stub_desktop_server(dir.path(), DesktopStubAnswer::Silent);
        let client =
            DesktopApprovalClient::new(path).with_timeout(std::time::Duration::from_millis(80));
        let decision = client
            .try_confirm(&desktop_request())
            .await
            .expect("timeout is a decision, not an error");
        assert_eq!(decision, Some(false), "silence past the deadline denies");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn desktop_client_reports_absence_when_socket_missing() {
        let dir = tempfile::tempdir().unwrap();
        let client = DesktopApprovalClient::new(dir.path().join("nope.sock"));
        let decision = client.try_confirm(&desktop_request()).await.unwrap();
        assert_eq!(decision, None, "no desktop -> fall back to the terminal");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn auto_handler_surfaces_the_desktop_decision() {
        let dir = tempfile::tempdir().unwrap();
        let (path, server) = stub_desktop_server(dir.path(), DesktopStubAnswer::Allow);
        let handler = AutoApprovalHandler::with_desktop_socket(path);
        assert!(
            handler
                .confirm(&desktop_request())
                .await
                .expect("desktop reachable"),
            "desktop allow must reach the agent"
        );
        server.await.unwrap();
    }
}
