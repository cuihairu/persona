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

#[cfg(unix)]
use crate::approval::{ApprovalKind, ApprovalOutcome, ApprovalRegistry};
// The Windows fork never builds the approval sink chain (a CI compile
// confirmed zero uses of this path)
#[cfg(unix)]
use crate::types::PasskeyApprovalRequest;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use tauri::Emitter;
use tauri::Runtime;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;

/// Socket filename under the agent state dir, matching the bridge's default.
pub const APPROVAL_SOCKET_NAME: &str = "passkey-approval.sock";

/// How long a popped-up approval may sit unanswered. Must stay below the
/// bridge's client-side timeout (150 s) so the desktop always answers first.
pub const APPROVAL_TIMEOUT: Duration = crate::approval::APPROVAL_TIMEOUT;

/// One line sent by the bridge (mirrors `bridge.rs` DesktopApprovalRequest).
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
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
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct ApprovalDecision {
    pub approved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[cfg(unix)]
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

/// How the server hands a pending approval to the GUI.
///
/// Abstracted so tests can capture payloads without spinning up a Tauri
/// app (whose mock runtime poisons the test's tokio reactor).
#[cfg(unix)]
pub trait PasskeyApprovalSink: Send + Sync + 'static {
    fn emit_request(&self, payload: &PasskeyApprovalRequest) -> anyhow::Result<()>;
}

/// Production sink: emits `persona://passkey-approval` to the frontend.
#[cfg(unix)]
pub struct TauriApprovalSink<R: Runtime> {
    app: tauri::AppHandle<R>,
}

#[cfg(unix)]
impl<R: Runtime> TauriApprovalSink<R> {
    pub fn new(app: tauri::AppHandle<R>) -> Self {
        Self { app }
    }
}

#[cfg(unix)]
impl<R: Runtime> PasskeyApprovalSink for TauriApprovalSink<R> {
    fn emit_request(&self, payload: &PasskeyApprovalRequest) -> anyhow::Result<()> {
        self.app
            .emit("persona://passkey-approval", payload)
            .map_err(|e| anyhow::anyhow!("failed to emit approval event: {e}"))
    }
}

/// Validate one bridge request line; `Err` is the decision to send back.
#[cfg(unix)]
fn parse_query(line: &str) -> Result<BridgeApprovalQuery, ApprovalDecision> {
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

/// [`run_passkey_approval_server`] with an injected sink (tests use a fake).
#[cfg(unix)]
pub async fn run_passkey_approval_server_with<S: PasskeyApprovalSink>(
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
        APPROVAL_TIMEOUT,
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

/// Accept loop, split out from [`run_passkey_approval_server`] so tests can
/// bind their own listener (temp dir, short timeout). Returns when the
/// shutdown signal fires (sender dropped counts as fired).
#[cfg(unix)]
async fn serve_on<S: PasskeyApprovalSink>(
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
#[cfg(unix)]
async fn handle_connection<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    K: PasskeyApprovalSink,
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

/// Delegate the consent decision to the GUI through the shared
/// [`ApprovalRegistry`]: it mints the `passkey-N` id, the sink emits the
/// event, and the outcome maps back onto the wire reasons (deadline
/// expires as `"timeout"`, everything else not-allowed is `"denied"`).
#[cfg(unix)]
async fn ask_frontend<K: PasskeyApprovalSink>(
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::approval::ApprovalKind;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// Payloads the fake sink "emitted", serialized as sent to the frontend.
    type CapturedPayloads = Arc<StdMutex<Vec<String>>>;

    /// Test sink: captures emitted payloads instead of talking to a GUI.
    ///
    /// This sidesteps `tauri::test::mock_app` entirely — its mock runtime
    /// poisons the test's tokio reactor (any socket/duplex IO after creating
    /// it never wakes), so no tauri app is spun up in these tests. The emit
    /// path itself is tauri framework surface, same as the SSH approval's.
    #[derive(Clone)]
    struct FakeSink {
        payloads: CapturedPayloads,
    }

    impl PasskeyApprovalSink for FakeSink {
        fn emit_request(&self, payload: &PasskeyApprovalRequest) -> anyhow::Result<()> {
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
        tokio::time::timeout(Duration::from_secs(3), turn)
            .await
            .unwrap_or_else(|_| panic!("server did not answer within 3s"))
    }

    /// Full server side of one connection over a duplex pair.
    async fn serve_one(
        sink: FakeSink,
        registry: ApprovalRegistry,
        service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
        io: DuplexStream,
        timeout: Duration,
    ) {
        let _ = handle_connection(io, &sink, &registry, &service, timeout).await;
        // dropping io closes the client's read side
    }

    /// One full duplex round trip; returns the answer, captured payloads and
    /// the registry for assertions.
    async fn roundtrip(
        service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>>,
        timeout: Duration,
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
    /// registry, exactly as the `passkey_approval_respond` command would.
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
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            };
            let request_id = payload["request_id"].as_str().unwrap().to_string();
            assert!(
                registry.resolve(ApprovalKind::Passkey, &request_id, allow),
                "request must be pending when the event fires"
            );
            return payload;
        }
    }

    #[test]
    fn parse_query_rejects_bad_versions_and_ops() {
        let good = r#"{"v":1,"op":"passkey_assert","origin":"https://github.com"}"#;
        assert!(parse_query(good).is_ok());

        assert_eq!(
            parse_query("not json"),
            Err(ApprovalDecision::deny("unsupported"))
        );
        assert_eq!(
            parse_query(r#"{"v":2,"op":"passkey_assert","origin":"https://x"}"#),
            Err(ApprovalDecision::deny("unsupported"))
        );
        // passkey_list is not gated — a query for it is a protocol misuse.
        assert_eq!(
            parse_query(r#"{"v":1,"op":"passkey_list","origin":"https://x"}"#),
            Err(ApprovalDecision::deny("unsupported"))
        );
        // Provider assertion shares the gate with extension assertion (P4.1);
        // provider enumeration is not let through, same as list.
        assert!(parse_query(
            r#"{"v":1,"op":"passkey_credential_provider_assert","origin":"https://github.com","item_id":"abc"}"#
        )
        .is_ok());
        assert_eq!(
            parse_query(r#"{"v":1,"op":"passkey_credential_provider_list","origin":"https://x"}"#),
            Err(ApprovalDecision::deny("unsupported"))
        );
        // credential_save (bridge protocol v4): a plugin saving/updating a login
        // goes through the same confirmation gate.
        assert!(parse_query(
            r#"{"v":1,"op":"credential_save","origin":"https://github.com","user_name":"bob@example.com"}"#
        )
        .is_ok());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn locked_service_answers_locked_without_bubbling_to_gui() {
        let service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let (answer, payloads, registry) = roundtrip(
            service,
            Duration::from_secs(5),
            concat!(
                r#"{"v":1,"op":"passkey_assert","origin":"https://github.com","item_id":"abc"}"#,
                "\n"
            ),
        )
        .await;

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

    /// End-to-end over a real Unix socket: serve_on's accept loop hands
    /// connections to handle_connection, answers each client, and survives
    /// a client that hangs up without sending anything. This module never
    /// creates a mock app, so the tokio reactor stays healthy for socket IO.
    #[tokio::test(flavor = "multi_thread")]
    async fn serve_on_accepts_real_sockets_and_survives_silent_clients() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("serve-on.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let registry = ApprovalRegistry::new();
        let sink = FakeSink {
            payloads: Arc::new(StdMutex::new(Vec::new())),
        };
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_on(
            listener,
            Arc::new(sink),
            registry,
            service,
            Duration::from_secs(5),
            shutdown_rx,
        ));

        // A silent client: connect, send nothing, hang up.
        tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::UnixStream::connect(&sock_path),
        )
        .await
        .expect("connect 1")
        .unwrap();

        // A real query still gets answered afterwards.
        let mut client = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::UnixStream::connect(&sock_path),
        )
        .await
        .expect("connect 2")
        .unwrap();
        client
            .write_all(
                concat!(
                    r#"{"v":1,"op":"passkey_assert","origin":"https://github.com","item_id":"abc"}"#,
                    "\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut answer))
            .await
            .expect("server answered in time")
            .unwrap();
        assert_eq!(
            String::from_utf8(answer).unwrap().trim(),
            r#"{"approved":false,"reason":"locked"}"#,
            "locked vault denies over the real socket"
        );

        // shutdown signal -> the accept loop exits gracefully (join completes)
        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("serve_on exits after the shutdown signal")
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn frontend_allow_reaches_the_bridge() {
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
            Duration::from_secs(5),
        ));

        let answer = ask_handle(
            &mut client,
            concat!(
                r#"{"v":1,"op":"passkey_assert","origin":"https://github.com","item_id":"abc"}"#,
                "\n"
            ),
        )
        .await;
        let payload = responder.await.unwrap();
        server_task.await.unwrap();
        assert_eq!(payload["request_id"], "passkey-1");
        assert_eq!(payload["operation"], "passkey_assert");
        assert_eq!(payload["origin"], "https://github.com");
        assert_eq!(payload["item_id"], "abc");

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
            Duration::from_secs(5),
        ));

        let answer = ask_handle(
            &mut client,
            concat!(r#"{"v":1,"op":"passkey_create","origin":"https://example.com","rp_id":"example.com","user_name":"alice"}"#, "\n"),
        )
        .await;
        let payload = responder.await.unwrap();
        server_task.await.unwrap();
        assert_eq!(payload["operation"], "passkey_create");
        assert_eq!(payload["rp_id"], "example.com");

        assert_eq!(answer.trim(), r#"{"approved":false,"reason":"denied"}"#);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unanswered_requests_deny_after_timeout() {
        let service = Arc::new(tokio::sync::Mutex::new(Some(unlocked_service().await)));
        let (answer, payloads, registry) = roundtrip(
            service.clone(),
            Duration::from_millis(80),
            concat!(
                r#"{"v":1,"op":"passkey_assert","origin":"https://github.com","item_id":"abc"}"#,
                "\n"
            ),
        )
        .await;

        assert_eq!(answer.trim(), r#"{"approved":false,"reason":"timeout"}"#);
        assert!(
            registry.pending_ids().is_empty(),
            "timed-out request must be removed from the map"
        );
        assert_eq!(
            payloads.lock().unwrap().len(),
            1,
            "the GUI was asked exactly once"
        );

        // `V1-AUDIT-003`: the expired consent is itself a verification
        // outcome, recorded as a timed-out re-auth row for the original
        // action (the passkey consent gates a `Use` ruling).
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
            Some("use"),
            "correlated to the original action"
        );
        assert_eq!(
            logs[0].reason.as_deref(),
            Some("the consent deadline expired")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn malformed_lines_are_answered_unsupported() {
        let service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let (answer, _payloads, _registry) =
            roundtrip(service, Duration::from_secs(5), "not json\n").await;
        assert_eq!(
            answer.trim(),
            r#"{"approved":false,"reason":"unsupported"}"#
        );

        // zero-byte write: connection closed with no answer (read hits EOF)
        let service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let sink = FakeSink {
            payloads: Arc::new(StdMutex::new(Vec::new())),
        };
        let registry = ApprovalRegistry::new();
        let (mut client, server) = tokio::io::duplex(1024);
        let server_task = tokio::spawn(serve_one(
            sink,
            registry,
            service,
            server,
            Duration::from_secs(5),
        ));
        client.write_all(b"").await.unwrap();
        client.shutdown().await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        server_task.await.unwrap();
        assert!(
            answer.is_empty(),
            "empty request must be closed, not answered"
        );
    }

    /// emit failure (GUI channel gone) -> answer deny and leave no dangling
    /// entry in the pending map (the emit-request error arm of ask_frontend).
    #[tokio::test]
    async fn failing_sink_denies_and_cleans_pending() {
        struct BrokenSink;

        impl PasskeyApprovalSink for BrokenSink {
            fn emit_request(&self, _payload: &PasskeyApprovalRequest) -> anyhow::Result<()> {
                Err(anyhow::anyhow!("gui channel gone"))
            }
        }

        let service: Arc<tokio::sync::Mutex<Option<persona_core::PersonaService>>> =
            Arc::new(tokio::sync::Mutex::new(Some(unlocked_service().await)));
        let registry = ApprovalRegistry::new();
        let (mut client, server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            client
                .write_all(concat!(r#"{"v":1,"op":"passkey_assert","origin":"https://github.com","item_id":"abc"}"#, "\n").as_bytes())
                .await
                .unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            String::from_utf8(answer).unwrap()
        });
        let _ = handle_connection(
            server,
            &BrokenSink,
            &registry,
            &service,
            Duration::from_secs(5),
        )
        .await;
        let answer = tokio::time::timeout(Duration::from_secs(3), writer)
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

    /// run_passkey_approval_server_with end to end: binds into the sandbox
    /// state dir, sets 0600 permissions, clears a leftover socket, and a
    /// real connection gets a locked answer.
    #[tokio::test]
    async fn approval_server_binds_sandbox_socket_with_owner_permissions() {
        let dir = tempfile::tempdir().unwrap();
        // Same process-wide lock as the agent tests: env is global, and parallel
        // tests would redirect each other's state dir.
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
        let server = tokio::spawn(run_passkey_approval_server_with(
            sink,
            registry,
            service,
            shutdown_rx,
        ));

        // Wait for the socket to come up and complete one locked answer.
        let answer = {
            let mut client = None;
            for _ in 0..100 {
                // Not ready yet (connection refused/timeout): yield to the scheduler and retry
                if let Ok(Ok(c)) = tokio::time::timeout(
                    Duration::from_millis(50),
                    tokio::net::UnixStream::connect(dir.path().join(APPROVAL_SOCKET_NAME)),
                )
                .await
                {
                    client = Some(c);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let mut client = client.expect("socket became connectable");
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            client
                .write_all(concat!(
                    r#"{"v":1,"op":"passkey_assert","origin":"https://github.com","item_id":"abc"}"#,
                    "\n"
                )
                .as_bytes())
                .await
                .unwrap();
            let mut buf = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut buf))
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(APPROVAL_SOCKET_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "socket must be owner-only");
        }

        // Graceful shutdown: signal -> server exits + socket file removed (bridge-side
        // connect fails immediately instead of hanging on an endpoint nobody
        // answers)
        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), server)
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
