//! Desktop-side approval server for CLI-launched agent signing requests.
//!
//! `persona-ssh-agent` started by `persona ssh agent` connects to a local
//! Unix socket (`agent_state_dir()/ssh-approval.sock`) for every gated
//! confirmation (client side: `persona_ssh_agent::approval::
//! DesktopApprovalClient`, A5/S16); this module answers those connections.
//! The wire protocol is one JSON line per direction, one request per
//! connection:
//!
//! ```text
//! {"v":1,"op":"ssh_sign","key_id":"…","fingerprint":"…","peer":"…","reason":"…"}
//! -> {"approved":true} | {"approved":false,"reason":"locked"|"denied"|"timeout"}
//! ```
//!
//! Unlocked sessions escalate to the GUI (`persona://ssh-approval` event
//! answered by the `ssh_approval_respond` command) through the shared
//! [`crate::approval::ApprovalRegistry`] — the same registry, event, and
//! respond command the embedded agent's `DesktopApprovalHandler` rides, so
//! the frontend cannot tell a CLI-launched agent's request from an embedded
//! one, and neither surface's modal can answer the other's id. A
//! locked/absent vault answers `locked` directly — nobody is at the desk to
//! approve anything.
//!
//! Unix-only: the socket concept does not exist on Windows, where the
//! server fails closed and the CLI daemon keeps its terminal prompt.

#[cfg(unix)]
use crate::approval::{ApprovalKind, ApprovalOutcome, ApprovalRegistry, APPROVAL_TIMEOUT};
#[cfg(unix)]
use crate::types::SshApprovalRequest;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use tauri::Emitter;
use tauri::Runtime;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;

/// Socket filename under the agent state dir, matching the agent-side
/// client (`persona_ssh_agent::approval::DESKTOP_APPROVAL_SOCKET_NAME`).
pub const APPROVAL_SOCKET_NAME: &str = "ssh-approval.sock";

/// One line sent by the agent (mirrors the client's wire struct in
/// `persona_ssh_agent::approval`).
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
struct SshApprovalQuery {
    v: u8,
    op: String,
    key_id: String,
    fingerprint: String,
    #[serde(default)]
    peer: Option<String>,
    reason: String,
}

/// One line answered by the desktop (mirrors the client's
/// `DesktopApprovalDecision`).
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct SshApprovalDecision {
    approved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[cfg(unix)]
impl SshApprovalDecision {
    fn approve() -> Self {
        Self {
            approved: true,
            reason: None,
        }
    }

    fn deny(reason: &str) -> Self {
        Self {
            approved: false,
            reason: Some(reason.to_string()),
        }
    }
}

/// How the server hands a pending approval to the GUI.
///
/// Abstracted so tests can capture payloads without spinning up a Tauri
/// app (whose mock runtime poisons the test's tokio reactor).
#[cfg(unix)]
pub trait SshApprovalSink: Send + Sync + 'static {
    fn emit_request(&self, payload: &SshApprovalRequest) -> anyhow::Result<()>;
}

/// Production sink: emits `persona://ssh-approval` to the frontend.
#[cfg(unix)]
pub struct TauriSshApprovalSink<R: Runtime> {
    app: tauri::AppHandle<R>,
}

#[cfg(unix)]
impl<R: Runtime> TauriSshApprovalSink<R> {
    pub fn new(app: tauri::AppHandle<R>) -> Self {
        Self { app }
    }
}

#[cfg(unix)]
impl<R: Runtime> SshApprovalSink for TauriSshApprovalSink<R> {
    fn emit_request(&self, payload: &SshApprovalRequest) -> anyhow::Result<()> {
        self.app
            .emit("persona://ssh-approval", payload)
            .map_err(|e| anyhow::anyhow!("failed to emit approval event: {e}"))
    }
}

/// Validate one agent request line; `Err` is the decision to send back.
#[cfg(unix)]
fn parse_query(line: &str) -> Result<SshApprovalQuery, SshApprovalDecision> {
    let query: SshApprovalQuery =
        serde_json::from_str(line).map_err(|_| SshApprovalDecision::deny("unsupported"))?;
    if query.v != 1 || query.op != "ssh_sign" {
        return Err(SshApprovalDecision::deny("unsupported"));
    }
    Ok(query)
}

/// Socket path under the agent state dir (same rule as the passkey
/// approval socket).
pub fn approval_socket_path() -> PathBuf {
    crate::commands::agent_state_dir().join(APPROVAL_SOCKET_NAME)
}

/// Bind the approval socket and serve agent connections until shut down.
///
/// Spawned from the same lifecycle as the passkey approval server (the
/// workspace `ssh_agent` flag gates it: start at init_service / flag on,
/// stop at flag off). Shutdown: as soon as `shutdown` signals (or the
/// sender is dropped), exit the accept loop, remove the socket file, and
/// discard unanswered SSH approvals.
#[cfg(unix)]
pub async fn run_ssh_approval_server<R: Runtime>(
    app: tauri::AppHandle<R>,
    registry: ApprovalRegistry,
    service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let sink = TauriSshApprovalSink::new(app);
    run_ssh_approval_server_with(sink, registry, service, shutdown).await
}

/// [`run_ssh_approval_server`] with an injected sink (tests use a fake).
#[cfg(unix)]
pub async fn run_ssh_approval_server_with<S: SshApprovalSink>(
    sink: S,
    registry: ApprovalRegistry,
    service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let path = approval_socket_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // A stale socket leftover (from a previous crashed process that never
    // cleaned up) blocks bind; but a live desktop instance listening must
    // not have its socket unconditionally removed (same rule as
    // passkey_bridge / transport.rs).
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
    {
        use std::os::unix::fs::PermissionsExt;
        // Only this user's processes may consult the desktop.
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    tracing::info!("ssh approval socket listening at {}", path.display());
    serve_on(
        listener,
        Arc::new(sink),
        registry.clone(),
        service,
        APPROVAL_TIMEOUT,
        shutdown,
    )
    .await?;
    // Normal exit (shutdown signal received): the socket file is removed so
    // agent-side connect fails immediately instead of hanging on an
    // endpoint nobody will answer.
    let _ = std::fs::remove_file(&path);
    // Drop unanswered approvals: after the sender drops, the agent client's
    // transport read fails and it denies.
    registry.discard_kind(ApprovalKind::Ssh);
    Ok(())
}

/// Accept loop, split out from [`run_ssh_approval_server`] so tests can
/// bind their own listener (temp dir, short timeout). Returns when the
/// shutdown signal fires (sender dropped counts as fired).
#[cfg(unix)]
async fn serve_on<S: SshApprovalSink>(
    listener: UnixListener,
    sink: Arc<S>,
    registry: ApprovalRegistry,
    service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    timeout: std::time::Duration,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    loop {
        let (stream, _addr) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("ssh approval server shutting down");
                return Ok(());
            }
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!("ssh approval accept failed: {e}");
                    continue;
                }
            }
        };
        let sink = sink.clone();
        let registry = registry.clone();
        let service = service.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, &*sink, &registry, &service, timeout).await {
                tracing::debug!("ssh approval connection ended: {e}");
            }
        });
    }
}

/// Serve one agent connection: read a request line, answer one decision line.
///
/// Generic over the IO type so tests can drive it over an in-memory duplex
/// instead of a real Unix socket.
#[cfg(unix)]
async fn handle_connection<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    K: SshApprovalSink,
>(
    stream: S,
    sink: &K,
    registry: &ApprovalRegistry,
    service: &Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    timeout: std::time::Duration,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        anyhow::bail!("agent closed before sending a request");
    }

    let decision = match parse_query(&line) {
        Err(deny) => deny,
        Ok(query) => {
            let unlocked = {
                let guard = service.lock().await;
                guard.as_ref().map(|s| s.is_unlocked()).unwrap_or(false)
            };
            if !unlocked {
                SshApprovalDecision::deny("locked")
            } else {
                ask_frontend(sink, registry, query, timeout).await
            }
        }
    };

    // `V1-AUDIT-003`: an expired signing consent is a verification outcome,
    // so it joins the re-auth lifecycle trace. A locked-vault refusal is a
    // lock ruling, not a verification, and stays out of this family.
    if decision.reason.as_deref() == Some("timeout") {
        if let Some(service) = service.lock().await.as_ref() {
            service
                .log_reauth_timed_out(persona_core::authz::AuthzAction::Sign)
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

/// Delegate the consent decision to the GUI through the shared
/// [`ApprovalRegistry`] (same event and respond command as the embedded
/// agent's handler): the registry mints the `ssh-N` id, the sink emits the
/// event, and the outcome maps back onto the wire reasons (deadline
/// expires as `"timeout"`, everything else not-allowed is `"denied"`).
#[cfg(unix)]
async fn ask_frontend<K: SshApprovalSink>(
    sink: &K,
    registry: &ApprovalRegistry,
    query: SshApprovalQuery,
    timeout: std::time::Duration,
) -> SshApprovalDecision {
    let payload_for = |request_id: &str| SshApprovalRequest {
        request_id: request_id.to_string(),
        key_id: query.key_id.clone(),
        fingerprint: query.fingerprint.clone(),
        operation: "sign".to_string(),
        peer: query.peer.clone(),
        reason: query.reason.clone(),
    };
    let outcome = registry
        .request(ApprovalKind::Ssh, timeout, |id| {
            sink.emit_request(&payload_for(id))
        })
        .await;
    match outcome {
        Ok(ApprovalOutcome::Allowed) => SshApprovalDecision::approve(),
        // explicit deny, dropped responder (frontend teardown / stop path)
        Ok(ApprovalOutcome::Denied) => SshApprovalDecision::deny("denied"),
        Ok(ApprovalOutcome::TimedOut) => SshApprovalDecision::deny("timeout"),
        Err(e) => {
            tracing::warn!("failed to emit ssh approval event: {e}");
            SshApprovalDecision::deny("denied")
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// Payloads the fake sink "emitted", serialized as sent to the frontend.
    type CapturedPayloads = Arc<StdMutex<Vec<String>>>;

    /// Test sink: captures emitted payloads instead of talking to a GUI
    /// (no tauri mock app — its mock runtime poisons the test's tokio
    /// reactor, same as the passkey bridge tests).
    #[derive(Clone)]
    struct FakeSink {
        payloads: CapturedPayloads,
    }

    impl SshApprovalSink for FakeSink {
        fn emit_request(&self, payload: &SshApprovalRequest) -> anyhow::Result<()> {
            self.payloads
                .lock()
                .unwrap()
                .push(serde_json::to_string(payload).unwrap());
            Ok(())
        }
    }

    /// Drive one connection through an in-memory duplex: request line in,
    /// answer line out (bounded so a broken server cannot hang the test).
    async fn ask_handle(io: &mut DuplexStream, line: &str) -> String {
        let turn = async {
            io.write_all(line.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            // read until EOF (handle_connection drops its side after answering)
            io.read_to_end(&mut answer).await.unwrap();
            String::from_utf8(answer).unwrap()
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), turn)
            .await
            .unwrap_or_else(|_| panic!("server did not answer within 3s"))
    }

    /// Full server side of one connection over a duplex pair.
    async fn serve_one(
        sink: FakeSink,
        registry: ApprovalRegistry,
        service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
        io: DuplexStream,
        timeout: std::time::Duration,
    ) {
        let _ = handle_connection(io, &sink, &registry, &service, timeout).await;
        // dropping io closes the client's read side
    }

    /// One full duplex round trip; returns the answer, captured payloads and
    /// the registry for assertions.
    async fn roundtrip(
        service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
        timeout: std::time::Duration,
        request_line: &str,
    ) -> (String, CapturedPayloads, ApprovalRegistry) {
        let sink = FakeSink {
            payloads: Arc::new(StdMutex::new(Vec::new())),
        };
        let payloads = sink.payloads.clone();
        let registry = ApprovalRegistry::new();
        let (mut client, server) = tokio::io::duplex(1024);
        let server_task = tokio::spawn(serve_one(sink, registry.clone(), service, server, timeout));
        let answer = ask_handle(&mut client, request_line).await;
        server_task.await.unwrap();
        (answer, payloads, registry)
    }

    /// Unlocked PersonaService backed by a throwaway database.
    /// Throwaway vault directories, kept writable for the whole test binary.
    ///
    /// A service closes its own connection pool on drop, so a per-fixture
    /// `TempDir` bound to the fixture's scope is removed from under a
    /// service that the test still queries afterwards: SQLite then answers
    /// "attempt to write a readonly database" and the row is lost silently
    /// (`write_audit_row` swallows repository errors), which reads exactly
    /// like the audit write never happened. One directory per test binary
    /// with a unique subdirectory per fixture keeps every database writable
    /// until the process exits.
    static DB_DIRS: std::sync::OnceLock<std::sync::Mutex<Option<tempfile::TempDir>>> =
        std::sync::OnceLock::new();
    static DB_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn db_dir() -> std::path::PathBuf {
        let mut guard = DB_DIRS.get_or_init(Default::default).lock().unwrap();
        let root = guard.get_or_insert_with(|| tempfile::tempdir().unwrap());
        let path = root.path().join(format!(
            "vault-{}",
            DB_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    async fn unlocked_service() -> persona_core::PersonaService {
        let db = persona_core::storage::Database::from_file(db_dir().join("test.db"))
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let mut service = persona_core::PersonaService::new(db).await.unwrap();
        service
            .initialize_user("correct horse battery staple")
            .await
            .unwrap();
        service
    }

    /// Wait for the first emitted payload and resolve it through the
    /// registry, exactly as the `ssh_approval_respond` command would.
    async fn answer_first_payload(
        payloads: CapturedPayloads,
        registry: ApprovalRegistry,
        allow: bool,
    ) -> serde_json::Value {
        loop {
            let payload = {
                let payloads = payloads.lock().unwrap();
                payloads.first().cloned()
            };
            let payload: serde_json::Value = match payload {
                Some(json) => serde_json::from_str(&json).unwrap(),
                None => {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    continue;
                }
            };
            let request_id = payload["request_id"].as_str().unwrap().to_string();
            assert!(
                registry.resolve(ApprovalKind::Ssh, &request_id, allow),
                "request must be pending when the event fires"
            );
            return payload;
        }
    }

    fn sign_query() -> &'static str {
        concat!(
            r#"{"v":1,"op":"ssh_sign","key_id":"key-1","fingerprint":"SHA256:abcd","peer":"example.com","reason":"policy"}"#,
            "\n"
        )
    }

    #[test]
    fn parse_query_rejects_bad_versions_and_ops() {
        assert!(parse_query(
            r#"{"v":1,"op":"ssh_sign","key_id":"k","fingerprint":"SHA256:x","reason":"policy"}"#
        )
        .is_ok());
        assert_eq!(
            parse_query("not json"),
            Err(SshApprovalDecision::deny("unsupported"))
        );
        assert_eq!(
            parse_query(
                r#"{"v":2,"op":"ssh_sign","key_id":"k","fingerprint":"SHA256:x","reason":"r"}"#
            ),
            Err(SshApprovalDecision::deny("unsupported"))
        );
        // Any op other than ssh_sign is a protocol misuse.
        assert_eq!(
            parse_query(r#"{"v":1,"op":"passkey_assert","origin":"https://x"}"#),
            Err(SshApprovalDecision::deny("unsupported"))
        );
        // Missing required fields is unsupported, not a crash.
        assert_eq!(
            parse_query(r#"{"v":1,"op":"ssh_sign","key_id":"k"}"#),
            Err(SshApprovalDecision::deny("unsupported"))
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn locked_service_answers_locked_without_bubbling_to_gui() {
        let service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let (answer, payloads, registry) =
            roundtrip(service, std::time::Duration::from_secs(5), sign_query()).await;

        assert_eq!(answer.trim(), r#"{"approved":false,"reason":"locked"}"#);
        assert!(
            payloads.lock().unwrap().is_empty(),
            "locked vault must not pop the GUI"
        );
        assert!(
            registry.pending_ids().is_empty(),
            "locked vault must not register pending approvals"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn frontend_allow_reaches_the_agent() {
        let service = Arc::new(tokio::sync::Mutex::new(Some(unlocked_service().await)));
        let sink = FakeSink {
            payloads: Arc::new(StdMutex::new(Vec::new())),
        };
        let payloads = sink.payloads.clone();
        let registry = ApprovalRegistry::new();
        let (mut client, server) = tokio::io::duplex(1024);

        let responder = {
            let payloads = payloads.clone();
            let registry = registry.clone();
            tokio::spawn(answer_first_payload(payloads, registry, true))
        };
        let server_task = tokio::spawn(serve_one(
            sink,
            registry,
            service,
            server,
            std::time::Duration::from_secs(5),
        ));

        let answer = ask_handle(&mut client, sign_query()).await;
        let payload = responder.await.unwrap();
        server_task.await.unwrap();
        assert!(payload["request_id"].as_str().unwrap().starts_with("ssh-"));
        assert_eq!(payload["operation"], "sign");
        assert_eq!(payload["key_id"], "key-1");
        assert_eq!(payload["peer"], "example.com");
        assert_eq!(payload["reason"], "policy");

        assert_eq!(answer.trim(), "{\"approved\":true}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn frontend_deny_is_forwarded_with_reason() {
        let service = Arc::new(tokio::sync::Mutex::new(Some(unlocked_service().await)));
        let sink = FakeSink {
            payloads: Arc::new(StdMutex::new(Vec::new())),
        };
        let payloads = sink.payloads.clone();
        let registry = ApprovalRegistry::new();
        let (mut client, server) = tokio::io::duplex(1024);

        let responder = {
            let payloads = payloads.clone();
            let registry = registry.clone();
            tokio::spawn(answer_first_payload(payloads, registry, false))
        };
        let server_task = tokio::spawn(serve_one(
            sink,
            registry,
            service,
            server,
            std::time::Duration::from_secs(5),
        ));

        let answer = ask_handle(&mut client, sign_query()).await;
        let _payload = responder.await.unwrap();
        server_task.await.unwrap();

        assert_eq!(answer.trim(), r#"{"approved":false,"reason":"denied"}"#);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unanswered_requests_deny_after_timeout() {
        let service = Arc::new(tokio::sync::Mutex::new(Some(unlocked_service().await)));
        let (answer, payloads, registry) = roundtrip(
            service.clone(),
            std::time::Duration::from_millis(80),
            sign_query(),
        )
        .await;

        assert_eq!(answer.trim(), r#"{"approved":false,"reason":"timeout"}"#);
        assert!(
            registry.pending_ids().is_empty(),
            "timed-out request must be removed from the registry"
        );
        assert_eq!(
            payloads.lock().unwrap().len(),
            1,
            "the GUI was asked exactly once"
        );

        // `V1-AUDIT-003`: the expired signing consent is a verification
        // outcome, recorded as a timed-out re-auth row for the original
        // action (SSH signing).
        let logs = service
            .lock()
            .await
            .as_ref()
            .unwrap()
            .query_audit_logs(persona_core::AuditLogQuery {
                action: Some(persona_core::AuditAction::AuthzReauthTimedOut),
                ..Default::default()
            })
            .await
            .expect("audit query");
        assert_eq!(logs.len(), 1, "exactly one timeout row: {logs:?}");
        assert!(!logs[0].success);
        assert_eq!(
            logs[0].metadata.get("action").map(String::as_str),
            Some("sign"),
            "correlated to the original action"
        );
        assert_eq!(
            logs[0].reason.as_deref(),
            Some("the consent deadline expired")
        );
    }

    /// emit failure (GUI channel gone) -> answer deny and leave no dangling
    /// entry in the registry.
    #[tokio::test]
    async fn failing_sink_denies_and_cleans_registry() {
        struct BrokenSink;

        impl SshApprovalSink for BrokenSink {
            fn emit_request(&self, _payload: &SshApprovalRequest) -> anyhow::Result<()> {
                Err(anyhow::anyhow!("gui channel gone"))
            }
        }

        let service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>> =
            Arc::new(tokio::sync::Mutex::new(Some(unlocked_service().await)));
        let registry = ApprovalRegistry::new();
        let (mut client, server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            client.write_all(sign_query().as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            String::from_utf8(answer).unwrap()
        });
        let _ = handle_connection(
            server,
            &BrokenSink,
            &registry,
            &service,
            std::time::Duration::from_secs(5),
        )
        .await;
        let answer = tokio::time::timeout(std::time::Duration::from_secs(3), writer)
            .await
            .expect("server answered in time")
            .unwrap();

        let decision: serde_json::Value =
            serde_json::from_str(answer.trim()).expect("decision line");
        assert_eq!(decision["approved"], serde_json::Value::Bool(false));
        assert_eq!(decision["reason"], "denied");
        assert!(
            registry.pending_ids().is_empty(),
            "failed emit must remove the pending entry"
        );
    }

    /// run_ssh_approval_server_with end to end: binds into the sandbox
    /// state dir, sets 0600 permissions, clears a leftover socket, and a
    /// real connection gets a locked answer.
    #[tokio::test]
    async fn approval_server_binds_sandbox_socket_with_owner_permissions() {
        let dir = tempfile::tempdir().unwrap();
        // Same process-wide lock as the agent tests: env is global, and
        // parallel tests would redirect each other's state dir.
        let _guard = crate::command_layer_tests::StateDirGuard::sandbox(&dir);

        let service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let registry = ApprovalRegistry::new();

        // Pre-place a leftover socket file: the server must clear it before binding.
        let stale = dir.path().join(APPROVAL_SOCKET_NAME);
        std::fs::write(&stale, b"stale").unwrap();

        let sink = FakeSink {
            payloads: Arc::new(StdMutex::new(Vec::new())),
        };
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ssh_approval_server_with(
            sink,
            registry,
            service,
            shutdown_rx,
        ));

        // Wait for the socket to come up and complete one locked answer.
        let answer = {
            let mut client = None;
            for _ in 0..100 {
                // Not ready yet (connection refused/timeout): yield to the
                // scheduler and retry
                if let Ok(Ok(c)) = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    tokio::net::UnixStream::connect(dir.path().join(APPROVAL_SOCKET_NAME)),
                )
                .await
                {
                    client = Some(c);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            let mut client = client.expect("socket became connectable");
            use tokio::io::AsyncReadExt;
            use tokio::io::AsyncWriteExt;
            client.write_all(sign_query().as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                client.read_to_end(&mut buf),
            )
            .await
            .expect("answer in time")
            .unwrap();
            String::from_utf8(buf).unwrap()
        };

        assert_eq!(
            answer.trim(),
            r#"{"approved":false,"reason":"locked"}"#,
            "locked service answers locked"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(APPROVAL_SOCKET_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "socket must be owner-only");
        }

        // Graceful shutdown: signal -> server exits + socket file removed
        // (agent-side connect fails immediately instead of hanging on an
        // endpoint nobody answers)
        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), server)
            .await
            .expect("server exits after the shutdown signal")
            .unwrap()
            .unwrap();
        assert!(
            !dir.path().join(APPROVAL_SOCKET_NAME).exists(),
            "socket file must be removed on shutdown"
        );
    }
}

/// Windows stub: the approval server speaks Unix domain sockets, which do
/// not exist here. Failing the spawn is the safe direction — the CLI agent
/// keeps its terminal prompt (its AutoApprovalHandler falls back when the
/// socket is unreachable).
#[cfg(not(unix))]
pub async fn run_ssh_approval_server<R: Runtime>(
    _app: tauri::AppHandle<R>,
    _registry: crate::approval::ApprovalRegistry,
    _service: std::sync::Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
    _shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    anyhow::bail!(
        "ssh approval server requires a Unix domain socket transport; \
         not available on Windows yet (the CLI agent keeps its terminal prompt)"
    )
}
