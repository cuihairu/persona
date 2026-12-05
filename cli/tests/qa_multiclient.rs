#![cfg(unix)]
//! Same-vault multi-client acceptance rig (todo V1-QA-001 / V1-QA-003 / V1-QA-004).
//!
//! One temporary encrypted vault is created by the real `persona init`
//! binary, then opened by three real clients:
//!//! - the **CLI** as a `persona list` subprocess (workspace `config.toml`
//!   discovery from the working directory, master password via env),
//! - the **Bridge NMH host** as a `persona bridge` subprocess speaking the
//!   real length-prefixed JSON frame protocol on stdio,
//! - the **SSH agent daemon** via `run_agent_with_approval` bound to a real
//!   Unix socket (the production load path, keys held in process memory;
//!   the daemon's own cross-process socket suite lives in
//!   `agents/ssh-agent/tests/daemon_test.rs`).
//!
//! A fourth in-process client plays the **desktop host** (the same
//! `PersonaService` face the desktop command layer wraps, armed `desktop`;
//! the desktop command layer's own session behavior is covered by
//! `desktop/src-tauri` command layer tests).
//!
//! Contract under test: `docs/src/design/session-contract.md` —
//! A1 (a desktop unlock is coordination, not capability: env-holding
//! clients keep working, source-less clients stay on the prompt path) and
//! A2 (after any host locks, every client's next protected request refuses
//! with `vault_locked`, even one still holding its env password source;
//! the desktop-embedded Connect data plane keeps returning 503 — covered by
//! `core::service::tests::connect`).
//!
//! Every failure message names the client and the vault path so a red run
//! pinpoints which face of which workspace broke (V1-QA-001 acceptance).
//!
//! The tests share one process (in-process env vars drive the agent daemon),
//! so they serialize on [`ENV_LOCK`]; child processes receive their
//! environment explicitly and an isolated `HOME`, and never touch the
//! developer's real `~/.persona` or any live Connect server.

use assert_cmd::Command;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use persona_core::models::{
    CredentialData, CredentialType, IdentityType, SecurityLevel, SshKeyData,
};
use persona_core::{Database, PersonaService};
use serde_json::{json, Value};
use std::io::{BufRead as _, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use tempfile::TempDir;

const PASSWORD: &str = "qa-rig-master-pin";

/// Serializes every test in this binary: the agent daemon and the desktop
/// host driver read process env vars, and a second test mutating them
/// mid-run would redirect the first one's daemon or leak a password.
static ENV_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------- fixtures

struct Rig {
    _dir: TempDir,
    /// Workspace directory holding `config.toml` + `identities.db` (the CLI
    /// subprocess runs with this as its working directory).
    ws: PathBuf,
    db_path: PathBuf,
    bridge_state_dir: PathBuf,
    /// Isolated HOME for every subprocess so `dirs::home_dir()` lookups
    /// (Connect port file, `~/.persona` defaults) resolve inside the tempdir.
    home: PathBuf,
    #[allow(dead_code)]
    identity_id: String,
    ssh_pub_blob: Vec<u8>,
}

fn write_ssh_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// OpenSSH public key line + wire blob for an ed25519 test key.
fn openssh_pub_line(seed: [u8; 32]) -> (String, Vec<u8>) {
    let signing = SigningKey::from_bytes(&seed);
    let pub_bytes = signing.verifying_key().to_bytes();
    let mut blob = Vec::new();
    write_ssh_string(&mut blob, b"ssh-ed25519");
    write_ssh_string(&mut blob, &pub_bytes);
    (
        format!("ssh-ed25519 {} qa-rig@host", BASE64.encode(&blob)),
        blob,
    )
}

/// Create the vault with the real binary, then seed one identity with a
/// password credential and an SSH key through the desktop host face.
async fn seed_rig(tag: &str) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir for the qa rig");
    let ws = dir.path().join("ws");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&ws).expect("create workspace dir");
    std::fs::create_dir_all(&home).expect("create isolated home");
    let db_path = ws.join("identities.db");
    let bridge_state_dir = dir.path().join("bridge-state");
    std::fs::create_dir_all(&bridge_state_dir).expect("create bridge state dir");

    // ---- client: real `persona init` binary ----
    let out = persona_cmd(&ws, &home)
        .args(["init", "--path"])
        .arg(&ws)
        .args(["--yes", "--encrypted", "--master-password"])
        .arg(PASSWORD)
        .output()
        .expect("spawn persona init");
    assert!(
        out.status.success(),
        "cli client (persona init) failed on workspace {}: {} {}",
        ws.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        db_path.exists(),
        "cli client (persona init) left no identities.db in {}",
        ws.display()
    );

    // ---- desktop host face: seed identity + credentials ----
    let db = Database::from_file(&db_path)
        .await
        .expect("desktop host face must open the vault the CLI binary created");
    db.migrate()
        .await
        .expect("desktop host face must migrate the vault");
    let mut desktop = PersonaService::new(db)
        .await
        .expect("desktop host face must construct its service");
    desktop.set_session_armer("desktop");
    assert_eq!(
        desktop
            .authenticate_user(PASSWORD)
            .await
            .expect("desktop host authenticate"),
        persona_core::auth::authentication::AuthResult::Success,
        "desktop host face failed to unlock {}",
        db_path.display()
    );

    let identity = desktop
        .create_identity(format!("qa-rig-{tag}"), IdentityType::Personal)
        .await
        .expect("desktop host face must create the identity");
    desktop
        .set_active_identity(identity.id)
        .await
        .expect("desktop host face must set the active identity");

    attach_login_credential(
        &db_path,
        &mut desktop,
        identity.id,
        "Example Login",
        "https://example.com/login",
    )
    .await;

    let seed = [0x5Au8; 32];
    let (pub_line, pub_blob) = openssh_pub_line(seed);
    desktop
        .create_credential(
            identity.id,
            "qa-rig-signing".to_string(),
            CredentialType::SshKey,
            SecurityLevel::High,
            &CredentialData::SshKey(SshKeyData {
                private_key: BASE64.encode(seed),
                public_key: pub_line,
                key_type: "ed25519".to_string(),
                passphrase: None,
            }),
        )
        .await
        .expect("desktop host face must seed the ssh credential");

    drop(desktop);
    Rig {
        _dir: dir,
        ws,
        db_path,
        bridge_state_dir,
        home,
        identity_id: identity.id.to_string(),
        ssh_pub_blob: pub_blob,
    }
}

/// A fresh `persona` subprocess command with the rig's isolated environment.
/// Master password / db overrides are added per call site.
fn persona_cmd(ws: &Path, home: &Path) -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin("persona"));
    cmd.current_dir(ws)
        .env("HOME", home)
        .env_remove("PERSONA_MASTER_PASSWORD")
        .env_remove("PERSONA_DB_PATH")
        .env_remove("PERSONA_CONNECT_PORT")
        .env_remove("PERSONA_AGENT_IDENTITY")
        .env_remove("PERSONA_AGENT_TARGET_HOST")
        .env_remove("PERSONA_AGENT_TEST_KEY_SEED")
        .env_remove("PERSONA_AGENT_TEST_KEY_COMMENT");
    cmd
}

/// The desktop host face for an already-initialized vault: authenticate and
/// return the service so the caller can `lock()` or re-authenticate.
async fn desktop_host(rig: &Rig) -> PersonaService {
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("desktop host face must open the vault");
    let mut service = PersonaService::new(db)
        .await
        .expect("desktop host face must construct its service");
    service.set_session_armer("desktop");
    assert_eq!(
        service
            .authenticate_user(PASSWORD)
            .await
            .expect("desktop host authenticate"),
        persona_core::auth::authentication::AuthResult::Success,
        "desktop host face failed to unlock {}",
        rig.db_path.display()
    );
    service
}

/// Seed a password login with its url/username record fields set (the
/// suggestion matcher reads those; `create_credential` only writes the
/// payload), through the given desktop host face.
async fn attach_login_credential(
    db_path: &Path,
    desktop: &mut PersonaService,
    identity_id: uuid::Uuid,
    name: &str,
    url: &str,
) -> uuid::Uuid {
    let mut cred = desktop
        .create_credential(
            identity_id,
            name.to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(persona_core::models::PasswordCredentialData {
                password: "seeded-password".to_string(),
                email: Some("alice@example.com".to_string()),
                security_questions: vec![],
            }),
        )
        .await
        .expect("desktop host face must seed the password credential");
    cred.username = Some("alice@example.com".to_string());
    cred.url = Some(url.to_string());
    {
        let db = Database::from_file(db_path)
            .await
            .expect("reopen the vault for the credential record update");
        use persona_core::storage::CredentialRepository;
        use persona_core::Repository as _;
        CredentialRepository::new(db)
            .update(&cred)
            .await
            .expect("desktop host face must attach the url to the credential");
    }
    cred.id
}

/// The CLI's own view of the active identity: `persona suggest --json`
/// reports the workspace authority's active identity name (it reads the
/// pointer without unlocking — no password involved).
fn cli_reported_active_identity(rig: &Rig) -> Option<String> {
    // `suggest` is a global-config command: point it at the workspace's
    // config.toml explicitly so the db and workspace-path lookups stay in
    // the rig's sandbox.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("--config")
        .arg(rig.ws.join("config.toml"))
        .args(["suggest", "--json"])
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona suggest");
    assert!(
        out.status.success(),
        "cli client (`persona suggest --json`) failed on {}: {}",
        rig.ws.display(),
        output_text(&out)
    );
    // The CLI logs INFO lines onto stdout ahead of the JSON payload; parse
    // from the first brace.
    let start = out
        .stdout
        .iter()
        .position(|&b| b == b'{')
        .unwrap_or_else(|| {
            panic!(
                "cli client: no JSON object in `suggest --json` output on {}: {}",
                rig.db_path.display(),
                output_text(&out)
            )
        });
    let v: Value = serde_json::from_slice(&out.stdout[start..]).unwrap_or_else(|e| {
        panic!(
            "cli client: non-JSON `suggest --json` output on {}: {e}",
            rig.db_path.display()
        )
    });
    v["active"].as_str().map(|s| s.to_string())
}

fn output_text(out: &std::process::Output) -> String {
    format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

// ------------------------------------------------------------ bridge client

/// One request/response exchange with the real bridge subprocess over the
/// NMH stdio frame protocol (u32 little-endian length + JSON).
fn bridge_exchange(
    child: &mut std::process::Child,
    kind: &str,
    payload: Value,
    rig: &Rig,
) -> Value {
    let request = json!({
        "request_id": "qa-rig-req",
        "type": kind,
        "payload": payload,
    });
    let body = serde_json::to_vec(&request).expect("serialize bridge request");
    {
        let stdin = child.stdin.as_mut().expect("bridge child stdin");
        stdin
            .write_all(&(body.len() as u32).to_le_bytes())
            .expect("write bridge frame length");
        stdin.write_all(&body).expect("write bridge frame body");
        stdin.flush().expect("flush bridge frame");
    }
    let stdout = child.stdout.as_mut().expect("bridge child stdout");
    let mut len_buf = [0u8; 4];
    stdout.read_exact(&mut len_buf).unwrap_or_else(|e| {
        panic!(
            "bridge client: no response header for `{kind}` on {}: {e}",
            rig.db_path.display()
        )
    });
    let len = u32::from_le_bytes(len_buf) as usize;
    assert!(
        len > 0 && len <= 10 * 1024 * 1024,
        "bridge client: invalid response frame length {len} for `{kind}` on {}",
        rig.db_path.display()
    );
    let mut buf = vec![0u8; len];
    stdout.read_exact(&mut buf).unwrap_or_else(|e| {
        panic!(
            "bridge client: truncated response for `{kind}` on {}: {e}",
            rig.db_path.display()
        )
    });
    serde_json::from_slice(&buf).unwrap_or_else(|e| {
        panic!(
            "bridge client: non-JSON response for `{kind}` on {}: {e}",
            rig.db_path.display()
        )
    })
}

fn spawn_bridge(rig: &Rig) -> std::process::Child {
    std::process::Command::new(assert_cmd::cargo::cargo_bin("persona"))
        .arg("bridge")
        .env("HOME", &rig.home)
        .env("PERSONA_DB_PATH", &rig.db_path)
        .env("PERSONA_BRIDGE_STATE_DIR", &rig.bridge_state_dir)
        .env("PERSONA_BRIDGE_REQUIRE_PAIRING", "0")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .env_remove("PERSONA_CONNECT_PORT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the bridge NMH host subprocess")
}

// ------------------------------------------------------------- agent client

const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENT_FAILURE: u8 = 5;

fn sign_request_body(key_blob: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = vec![SSH_AGENTC_SIGN_REQUEST];
    write_ssh_string(&mut p, key_blob);
    write_ssh_string(&mut p, data);
    p.extend_from_slice(&0u32.to_be_bytes()); // flags
    p
}

/// One raw packet exchange with the agent daemon over its real socket.
async fn agent_exchange(stream: &mut tokio::net::UnixStream, body: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .await
        .expect("write agent request length");
    stream
        .write_all(body)
        .await
        .expect("write agent request body");
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .expect("read agent response length");
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .expect("read agent response body");
    buf
}

/// Connect to the daemon socket, retrying while it binds.
async fn connect_with_retry(socket_path: &Path) -> tokio::net::UnixStream {
    for _ in 0..100 {
        if let Ok(stream) = tokio::net::UnixStream::connect(socket_path).await {
            return stream;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!(
        "agent client: socket {} never came up",
        socket_path.display()
    );
}

/// Configure process env for the daemon (production load path: the vault db
/// + master password), then spawn it. Returns the abort handle.
fn spawn_agent_daemon(
    rig: &Rig,
    socket_path: &Path,
    state_dir: &Path,
) -> tokio::task::JoinHandle<anyhow::Result<()>> {
    std::env::set_var("PERSONA_AGENT_SOCKET_PATH", socket_path);
    std::env::set_var("PERSONA_AGENT_STATE_DIR", state_dir);
    std::env::set_var("PERSONA_DB_PATH", &rig.db_path);
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);
    // Keep the real vault path: no injected test key, no identity filter.
    std::env::remove_var("PERSONA_AGENT_TEST_KEY_SEED");
    std::env::remove_var("PERSONA_AGENT_TEST_KEY_COMMENT");
    std::env::remove_var("PERSONA_AGENT_REQUIRE_CONFIRM");
    tokio::spawn(persona_ssh_agent::run_agent_with_approval(None))
}

// ------------------------------------------------------------------ V1-QA-001

/// The rig's own acceptance: one temp encrypted vault created by the real
/// `persona init` binary serves the real CLI, Bridge and agent clients
/// against the seeded data.
#[tokio::test]
// The std mutex deliberately spans the whole async body: the agent daemon
// reads process env vars that must stay pinned for every await below (same
// pattern as the bridge unit tests' ENV_LOCK).
#[allow(clippy::await_holding_lock)]
async fn qa001_same_vault_serves_real_cli_bridge_and_agent_clients() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa001").await;

    // CLI subprocess: workspace discovery + env-sourced unlock.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "cli client (`persona list`) failed on workspace {}: {}",
        rig.ws.display(),
        output_text(&out)
    );
    assert!(
        output_text(&out).contains("qa-rig-qa001"),
        "cli client (`persona list`) on {} did not show the seeded identity: {}",
        rig.ws.display(),
        output_text(&out)
    );

    // Bridge subprocess: honest status face + vault-reading suggestions.
    let mut bridge = spawn_bridge(&rig);
    let status = bridge_exchange(&mut bridge, "status", json!({}), &rig);
    assert!(
        status["ok"].as_bool() == Some(true),
        "bridge client (`status`) failed on {}: {:?}",
        rig.db_path.display(),
        status["error"]
    );
    assert_eq!(
        status["payload"]["locked"].as_bool(),
        Some(false),
        "bridge client (`status`) must report the freshly seeded vault as unlocked on {}",
        rig.db_path.display()
    );
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(true),
        "bridge client (`get_suggestions`) failed on {}: {:?}",
        rig.db_path.display(),
        suggestions["error"]
    );
    assert!(
        suggestions["payload"]["items"]
            .as_array()
            .is_some_and(|items| !items.is_empty()),
        "bridge client (`get_suggestions`) on {} returned no suggestions for the seeded credential: {suggestions}",
        rig.db_path.display()
    );
    let _ = bridge.kill();
    let _ = bridge.wait();

    // Agent daemon: production load path, then a real socket signature.
    let agent_dir = rig._dir.path().join("agent");
    std::fs::create_dir_all(&agent_dir).expect("agent state dir");
    let socket_path = agent_dir.join("qa.sock");
    let state_dir = agent_dir.join("state");
    let daemon = spawn_agent_daemon(&rig, &socket_path, &state_dir);
    let mut stream = connect_with_retry(&socket_path).await;
    let resp = agent_exchange(
        &mut stream,
        &sign_request_body(&rig.ssh_pub_blob, b"qa-rig-payload"),
    )
    .await;
    assert_eq!(
        resp.first().copied(),
        Some(SSH_AGENT_SIGN_RESPONSE),
        "agent client: sign on {} did not return a signature packet: {:?}",
        rig.db_path.display(),
        &resp[..resp.len().min(4)]
    );
    assert!(
        resp.len() > 4,
        "agent client: empty signature payload on {}",
        rig.db_path.display()
    );
    drop(stream);
    daemon.abort();
}

// ------------------------------------------------------------------ V1-QA-003

/// A1: the desktop unlock coordinates other clients but grants them nothing.
/// The env-holding CLI keeps working without re-prompting; a CLI without a
/// password source stays locked (its next request goes down the prompt path,
/// not through a transferred key), and the shared row stays untouched.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa003_desktop_unlock_coordinates_env_cli_and_leaves_sourceless_cli_locked() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa003").await;

    // Desktop host unlocks the shared session row.
    let _desktop = desktop_host(&rig).await;

    // A1 env branch: the CLI holding its env source just works — no re-prompt
    // (a prompt would fail on the piped stdio and fail the command).
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "cli client (env source) must keep working after the desktop unlock on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    assert!(
        !output_text(&out).contains("Enter master password"),
        "cli client (env source) must not fall back to the prompt after the desktop unlock on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // A1 no-source branch: the desktop unlock transfers no key material, so a
    // source-less CLI is NOT unlocked — but the row is active, so its refusal
    // is the ordinary missing-password prompt path, not a `vault_locked`
    // gate verdict.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success(),
        "cli client (no source) must not succeed on a vault it holds no key for: {}",
        output_text(&out)
    );
    assert!(
        !output_text(&out).contains("The vault is locked"),
        "cli client (no source) must hit the password prompt path (row active), not the lock gate, on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // The row is still active: the env-holding CLI's own success re-armed it
    // tagged `cli` (A1's lawful source holder re-arming), and the failed
    // source-less attempt — which never got past the password prompt —
    // changed nothing.
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("reopen vault");
    let service = PersonaService::new(db.clone())
        .await
        .expect("reopen service");
    let row = service
        .observe_session_state()
        .await
        .expect("read session row");
    assert!(
        !row.locked,
        "a failed source-less CLI must not lock the shared row on {}",
        rig.db_path.display()
    );
    assert_eq!(
        row.armed_by.as_deref(),
        Some("cli"),
        "the env-holding CLI's success must be the last armer recorded on {}",
        rig.db_path.display()
    );
}

// ------------------------------------------------------------------ V1-QA-004

/// A2: once the desktop host locks, every client's next protected request
/// refuses — the CLI and bridge even though they still hold the env source,
/// the agent through its per-sign gate on keys already in memory — and
/// everything reopens when the desktop host unlocks again.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa004_desktop_lock_refuses_cli_bridge_and_agent_then_reopens() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa004").await;

    // Desktop host unlocks; the agent loads keys (authenticating, holding
    // them in process memory); CLI and bridge prove the vault is open.
    let mut desktop = desktop_host(&rig).await;

    let agent_dir = rig._dir.path().join("agent");
    std::fs::create_dir_all(&agent_dir).expect("agent state dir");
    let socket_path = agent_dir.join("qa.sock");
    let state_dir = agent_dir.join("state");
    let daemon = spawn_agent_daemon(&rig, &socket_path, &state_dir);
    let mut stream = connect_with_retry(&socket_path).await;
    let resp = agent_exchange(
        &mut stream,
        &sign_request_body(&rig.ssh_pub_blob, b"qa-rig-before-lock"),
    )
    .await;
    assert_eq!(
        resp.first().copied(),
        Some(SSH_AGENT_SIGN_RESPONSE),
        "agent client: sign must work before the desktop lock on {}",
        rig.db_path.display()
    );

    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "cli client must work before the desktop lock on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // ---- desktop locks: A2 hits every client ----
    desktop.lock().await;

    // CLI: refused although the env source is still in its environment.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success(),
        "cli client must refuse after the desktop lock even with its env source on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    assert!(
        output_text(&out).contains("The vault is locked"),
        "cli client refusal after the desktop lock must be the vault_locked verdict on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // Bridge: the status face answers honestly (locked=true, no re-arm) and
    // the vault-reading face refuses.
    let mut bridge = spawn_bridge(&rig);
    let status = bridge_exchange(&mut bridge, "status", json!({}), &rig);
    assert!(
        status["ok"].as_bool() == Some(true),
        "bridge client (`status`) must answer honestly on a locked row on {}: {:?}",
        rig.db_path.display(),
        status["error"]
    );
    assert_eq!(
        status["payload"]["locked"].as_bool(),
        Some(true),
        "bridge client (`status`) must report locked=true after the desktop lock on {}",
        rig.db_path.display()
    );
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(false)
            && suggestions["error"]
                .as_str()
                .is_some_and(|e| e.contains("The vault is locked")),
        "bridge client (`get_suggestions`) must refuse after the desktop lock even with its env source on {}: {suggestions}",
        rig.db_path.display()
    );

    // Agent: the same in-memory keys now refuse on the per-sign gate.
    let resp = agent_exchange(
        &mut stream,
        &sign_request_body(&rig.ssh_pub_blob, b"qa-rig-after-lock"),
    )
    .await;
    assert_eq!(
        resp.first().copied(),
        Some(SSH_AGENT_FAILURE),
        "agent client: sign must refuse after the desktop lock on {}",
        rig.db_path.display()
    );

    // ---- recovery: the desktop host unlocks; every client reopens ----
    drop(desktop_host(&rig).await);

    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "cli client must work again after the desktop re-unlock on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(true),
        "bridge client (`get_suggestions`) must work again after the desktop re-unlock on {}: {:?}",
        rig.db_path.display(),
        suggestions["error"]
    );

    let resp = agent_exchange(
        &mut stream,
        &sign_request_body(&rig.ssh_pub_blob, b"qa-rig-after-unlock"),
    )
    .await;
    assert_eq!(
        resp.first().copied(),
        Some(SSH_AGENT_SIGN_RESPONSE),
        "agent client: the same in-memory keys must sign again after the desktop re-unlock on {}",
        rig.db_path.display()
    );

    drop(stream);
    let _ = bridge.kill();
    let _ = bridge.wait();
    daemon.abort();
}

// ------------------------------------------------------------------ V1-QA-002

/// The active identity is workspace authority plus the shared row's
/// observable snapshot (session contract ruling 3, V1-SESSION-006/007/008/009):
/// after the desktop host switches, the CLI's and the bridge's NEXT requests
/// adopt the new identity — `persona suggest --json` reports the new active
/// identity name (it reads the workspace authority), and the bridge's
/// suggestions draw from the new identity's credential pool only.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa002_desktop_identity_switch_adopts_in_cli_and_bridge_next_requests() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa002").await;

    // Second identity with its own credential at a different origin; the
    // first identity stays active for now.
    let mut secondary = desktop_host(&rig).await;
    let identity_b = secondary
        .create_identity("qa-rig-secondary".to_string(), IdentityType::Personal)
        .await
        .expect("desktop host face must create the second identity");
    attach_login_credential(
        &rig.db_path,
        &mut secondary,
        identity_b.id,
        "Bank Login",
        "https://bank.example.com/login",
    )
    .await;
    drop(secondary);

    // ---- baseline: identity A is active for both clients ----
    let reported = cli_reported_active_identity(&rig);
    assert_eq!(
        reported.as_deref(),
        Some("qa-rig-qa002"),
        "cli client baseline on {} must report identity A as the active one (got {reported:?})",
        rig.db_path.display()
    );

    let mut bridge = spawn_bridge(&rig);
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(true)
            && suggestions["payload"]["items"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
        "bridge client baseline on {} must suggest identity A's credential: {suggestions}",
        rig.db_path.display()
    );

    // ---- the desktop host switches to identity B (SESSION-007 entry) ----
    {
        let desktop = desktop_host(&rig).await;
        desktop
            .set_active_identity(identity_b.id)
            .await
            .expect("desktop host face must switch the active identity");
    }

    // Both surfaces moved together (SESSION-009's double-write): the shared
    // row's observable snapshot and the workspace authority the bridge reads.
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("reopen vault");
    let service = PersonaService::new(db.clone())
        .await
        .expect("reopen service");
    let row = service
        .observe_session_state()
        .await
        .expect("read session row");
    assert_eq!(
        row.identity_id.as_deref(),
        Some(identity_b.id.to_string().as_str()),
        "the shared row snapshot on {} must follow the desktop switch",
        rig.db_path.display()
    );
    drop(service);
    drop(db);

    // CLI: the NEXT request adopts B.
    let reported = cli_reported_active_identity(&rig);
    assert_eq!(
        reported.as_deref(),
        Some("qa-rig-secondary"),
        "cli client on {} must adopt the new identity after the desktop switch (got {reported:?})",
        rig.db_path.display()
    );

    // Bridge: the NEXT suggestion draws from B's pool — every suggestion
    // after the switch belongs to B ("Bank Login"); identity A's
    // "Example Login" left the pool with the switch.
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://bank.example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(true)
            && suggestions["payload"]["items"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
        "bridge client on {} must suggest the new identity's credential after the switch: {suggestions}",
        rig.db_path.display()
    );
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    // The suggestion matcher scores by host suffix, so B's
    // bank.example.com login legitimately answers an example.com request —
    // the contract point is that the POOL moved to B: A's credential must
    // not appear anywhere in the answer.
    let items = suggestions["payload"]["items"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        suggestions["ok"].as_bool() == Some(true)
            && items.iter().all(|item| item["title"].as_str() != Some("Example Login")),
        "bridge client on {} must not suggest the old identity's credential after the switch: {suggestions}",
        rig.db_path.display()
    );
    let _ = bridge.kill();
    let _ = bridge.wait();
}

// ------------------------------------------------------------------ V1-QA-005

/// Connect revocation against real clients (reusing the existing Connect
/// revocation regression's semantics, todo V1-QA-005): the desktop face
/// issues two tokens with disjoint identity scopes, a real `persona connect
/// serve` subprocess serves the data plane, and an HTTP client in this test
/// process plays the other machine's client. Revoking token X makes its very
/// next request fail with 401 (identical for unknown tokens, no cache
/// window), while the untouched control token Y keeps working within its
/// own authorization.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa005_connect_revocation_hits_the_real_client_on_the_next_request() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa005").await;

    // Second identity with its own credential, for the control token's scope.
    let mut secondary = desktop_host(&rig).await;
    let identity_b = secondary
        .create_identity("qa-rig-secondary".to_string(), IdentityType::Personal)
        .await
        .expect("desktop host face must create the second identity");
    attach_login_credential(
        &rig.db_path,
        &mut secondary,
        identity_b.id,
        "Bank Login",
        "https://bank.example.com/login",
    )
    .await;

    let scope_for = |id: uuid::Uuid| persona_core::connect::ConnectTokenScope {
        identities: vec![id],
        item_types: vec![persona_core::connect::ConnectItemType::Password],
        verbs: vec![persona_core::connect::ConnectVerb::Read],
    };
    let (token_x, row_x) = secondary
        .create_connect_token(
            "qa-rig-revoked".to_string(),
            scope_for(identity_a_id(&rig)),
            None,
            None,
        )
        .await
        .expect("desktop host face must issue the revoked-token");
    let (token_y, _row_y) = secondary
        .create_connect_token(
            "qa-rig-control".to_string(),
            scope_for(identity_b.id),
            None,
            None,
        )
        .await
        .expect("desktop host face must issue the control token");
    drop(secondary);

    // Real Connect server as its own process (loopback TCP, port assigned
    // by the OS and printed on stdout).
    let mut serve = std::process::Command::new(assert_cmd::cargo::cargo_bin("persona"))
        .arg("connect")
        .arg("serve")
        .arg("--port")
        .arg("0")
        .arg("--passphrase-env")
        .arg("PERSONA_MASTER_PASSWORD")
        .current_dir(&rig.ws)
        .env("HOME", &rig.home)
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the connect serve subprocess");
    let port = read_serve_port(&mut serve, &rig);

    // Token X reaches its scope while it is still valid (the server starts
    // unlocking asynchronously: 503 until then).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (status, _) = connect_get(port, "/api/v1/connect/identities", Some(&token_x)).await;
        if status == 200 {
            break;
        }
        assert!(
            status == 503,
            "connect client (token X) got an unexpected status {status} on {}",
            rig.db_path.display()
        );
        assert!(
            deadline > std::time::Instant::now(),
            "connect serve never unlocked within the deadline on {}",
            rig.db_path.display()
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // Scope enforcement for both tokens: each sees exactly its own identity.
    let (status, body) = connect_get(port, "/api/v1/connect/identities", Some(&token_x)).await;
    assert_eq!(
        status,
        200,
        "connect client (token X) identities list on {}",
        rig.db_path.display()
    );
    let text = body.to_string();
    assert!(
        text.contains("qa-rig-qa005") && !text.contains("qa-rig-secondary"),
        "connect client (token X) must see only identity A on {}: {body}",
        rig.db_path.display()
    );
    let (status, body) = connect_get(port, "/api/v1/connect/items", Some(&token_y)).await;
    assert_eq!(
        status,
        200,
        "connect client (control token) items list on {}",
        rig.db_path.display()
    );
    let text = body.to_string();
    assert!(
        text.contains("Bank Login") && !text.contains("Example Login"),
        "connect client (control token) must only reach identity B's items on {}: {body}",
        rig.db_path.display()
    );

    // ---- the desktop face revokes token X ----
    {
        let desktop = desktop_host(&rig).await;
        let revoked = desktop
            .revoke_connect_token(&row_x.id)
            .await
            .expect("desktop host face must revoke the token");
        assert!(
            revoked,
            "revoking token {} on {} must succeed",
            row_x.id,
            rig.db_path.display()
        );
    }

    // The client still holding X's plaintext gets 401 on the very next
    // request (revoked and unknown tokens are indistinguishable, no cache).
    let (status, _) = connect_get(port, "/api/v1/connect/identities", Some(&token_x)).await;
    assert_eq!(
        status,
        401,
        "connect client (revoked token X) must fail immediately after revocation on {}",
        rig.db_path.display()
    );

    // The control token keeps working within its own authorization.
    let (status, body) = connect_get(port, "/api/v1/connect/items", Some(&token_y)).await;
    assert_eq!(
        status,
        200,
        "connect client (control token) must keep working after X's revocation on {}: {body}",
        rig.db_path.display()
    );
    assert!(
        body.to_string().contains("Bank Login"),
        "connect client (control token) must still serve its scope on {}: {body}",
        rig.db_path.display()
    );

    let _ = serve.kill();
    let _ = serve.wait();
}

/// The active identity seeded by [`seed_rig`], for scope construction.
fn identity_a_id(rig: &Rig) -> uuid::Uuid {
    uuid::Uuid::parse_str(&rig.identity_id).expect("parse the seeded identity id")
}

/// One Connect data-plane request over loopback HTTP. No `Origin` header is
/// sent (a browser origin is rejected with 403 by design) and proxy env vars
/// are ignored so the request cannot leave loopback.
async fn connect_get(port: u16, path: &str, token: Option<&str>) -> (u16, Value) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("build the loopback http client");
    let mut req = client.get(format!("http://127.0.0.1:{port}{path}"));
    if let Some(token) = token {
        req = req.header("Authorization", format!("Bearer {token}"));
    }
    let resp = req.send().await.expect("connect data-plane request");
    let status = resp.status().as_u16();
    let body = resp.json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

/// Wait for the serve subprocess to print its assigned port. std blocking
/// IO on a helper thread (ChildStdout is not AsyncRead; the channel handoff
/// keeps the async body free of blocking reads past this point).
fn read_serve_port(serve: &mut std::process::Child, rig: &Rig) -> u16 {
    let stdout = serve.stdout.take().expect("serve stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    let db = rig.db_path.clone();
    std::thread::spawn(move || {
        let reader = std::io::BufReader::new(stdout);
        for line in reader.lines() {
            let line = match line {
                Ok(line) => line,
                Err(_) => break,
            };
            if let Some(rest) = line.strip_prefix("\u{1f50c} Connect listener on http://127.0.0.1:")
            {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                let _ = tx.send(digits);
                break;
            }
        }
    });
    let digits = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("connect serve never printed its port on {}", db.display()));
    digits.parse().unwrap_or_else(|_| {
        panic!(
            "connect serve printed an unparseable port `{digits}` on {}",
            db.display()
        )
    })
}

// ------------------------------------------------------------------ V1-QA-006

/// Restart recovery per the session contract (todo V1-QA-006): a process
/// dying mid-life is not a lock (ruling 4) — the shared row keeps its state
/// and every NEW process must authenticate with its own key material; a
/// locked row stays locked across restarts and only a fresh authentication
/// moves it.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa006_restart_requires_reauthentication_per_the_session_contract() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa006").await;

    // ---- scenario B: abnormal termination while unlocked ----
    // A bridge subprocess unlocks the row (its status poll authenticates and
    // arms it tagged bridge), then it is killed mid-life with SIGKILL.
    let mut bridge = spawn_bridge(&rig);
    let status = bridge_exchange(&mut bridge, "status", json!({}), &rig);
    assert!(
        status["ok"].as_bool() == Some(true),
        "bridge client status must arm the row on {}: {:?}",
        rig.db_path.display(),
        status["error"]
    );
    let _ = bridge.kill();
    let _ = bridge.wait();

    // Ruling 4: the death is not a lock. The row survives active, still
    // tagged with its (now dead) armer.
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("reopen vault");
    let service = PersonaService::new(db.clone())
        .await
        .expect("reopen service");
    let row = service
        .observe_session_state()
        .await
        .expect("read session row after the abnormal exit");
    assert!(
        !row.locked,
        "an abnormal exit must NOT lock the shared row on {}",
        rig.db_path.display()
    );
    assert_eq!(
        row.armed_by.as_deref(),
        Some("bridge"),
        "the row on {} must keep the dead armer's tag after an abnormal exit",
        rig.db_path.display()
    );
    drop(service);
    drop(db);

    // A fresh CLI process (the "restart") holds no key material: without a
    // source it stays on the prompt path — the active row does not transfer
    // keys to a new process.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success(),
        "a restarted CLI without a source must not inherit the unlocked row on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    assert!(
        !output_text(&out).contains("The vault is locked"),
        "a restarted CLI without a source must hit the prompt path, not the lock gate, on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // With its own env source the restarted CLI re-authenticates itself (A1's
    // lawful source holder), which is exactly the required re-authentication.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "a restarted CLI with its own env source must re-authenticate successfully on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("reopen vault");
    let service = PersonaService::new(db.clone())
        .await
        .expect("reopen service");
    let row = service
        .observe_session_state()
        .await
        .expect("read session row");
    assert_eq!(
        row.armed_by.as_deref(),
        Some("cli"),
        "the restarted CLI's re-authentication must be the last armer on {}",
        rig.db_path.display()
    );
    drop(service);
    drop(db);

    // ---- scenario A: locked, then restart ----
    let mut desktop = desktop_host(&rig).await;
    desktop.lock().await;
    drop(desktop);

    // The lock persists across the restart. A restarted CLI is refused by
    // the gate BEFORE any password is read — so a WRONG password and the
    // CORRECT password get the identical refusal (a locked row gives no
    // password oracle). Re-unlocking is a deliberate unlock client's action
    // (the desktop unlock screen / agent key load construct the service
    // ungated), not something an ordinary protected command can do.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", "not-the-password")
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success() && output_text(&out).contains("The vault is locked"),
        "a restarted CLI with a wrong password must get the lock verdict on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success() && output_text(&out).contains("The vault is locked"),
        "a restarted CLI must stay refused after the lock even with the correct password on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // The deliberate unlock client (the same ungated-construct +
    // authenticate entry the desktop unlock screen drives) re-arms the row.
    let _desktop = desktop_host(&rig).await;

    // Now the restarted CLI's protected request behaves per A1 again.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "after the deliberate re-unlock the restarted CLI must work again on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("reopen vault");
    let service = PersonaService::new(db.clone())
        .await
        .expect("reopen service");
    let row = service
        .observe_session_state()
        .await
        .expect("read session row after the restarted unlock");
    assert!(
        !row.locked,
        "the deliberate re-unlock must have re-armed the row on {}",
        rig.db_path.display()
    );
    assert!(
        row.unlock_epoch >= 3,
        "the restart scenarios must have advanced the unlock epoch on {} (got {})",
        rig.db_path.display(),
        row.unlock_epoch
    );
}

// ------------------------------------------------------------------ V1-QA-009

/// Same-vault concurrent writes (todo V1-QA-009): two independent clients
/// (separate connections, both unlocked) add credentials at the same moment
/// and edit the same record at the same moment. Every outcome must be the
/// predicted one — SQLite serializes the writers, so both adds land and the
/// concurrent edit converges to a single last-writer state — and the read
/// back plus the audit trail must agree with what the clients did.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa009_same_vault_concurrent_writes_converge_with_consistent_audit() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa009").await;
    let identity = identity_a_id(&rig);

    // Two independent unlocked clients on the same vault.
    let client1 = desktop_host(&rig).await;
    let client2 = desktop_host(&rig).await;

    let make_data = |name: &str| {
        CredentialData::Password(persona_core::models::PasswordCredentialData {
            password: format!("pw-{name}"),
            email: Some("alice@example.com".to_string()),
            security_questions: vec![],
        })
    };
    let id1 = identity;
    let id2 = identity;
    let data_one = make_data("one");
    let data_two = make_data("two");
    let (r1, r2) = tokio::join!(
        client1.create_credential(
            id1,
            "Concurrent One".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &data_one,
        ),
        client2.create_credential(
            id2,
            "Concurrent Two".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &data_two,
        ),
    );
    let cred1 = r1.unwrap_or_else(|e| {
        panic!(
            "client1 concurrent add on {} failed: {e}",
            rig.db_path.display()
        )
    });
    let cred2 = r2.unwrap_or_else(|e| {
        panic!(
            "client2 concurrent add on {} failed: {e}",
            rig.db_path.display()
        )
    });
    assert_ne!(
        cred1.id,
        cred2.id,
        "concurrent adds must create distinct records on {}",
        rig.db_path.display()
    );

    // Read back from a third connection: both records exist exactly once.
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        use persona_core::storage::CredentialRepository;
        use persona_core::Repository as _;
        let repo = CredentialRepository::new(db);
        let back1 = repo
            .find_by_id(&cred1.id)
            .await
            .expect("read back cred1")
            .unwrap_or_else(|| panic!("cred1 {} missing on {}", cred1.id, rig.db_path.display()));
        let back2 = repo
            .find_by_id(&cred2.id)
            .await
            .expect("read back cred2")
            .unwrap_or_else(|| panic!("cred2 {} missing on {}", cred2.id, rig.db_path.display()));
        assert_eq!(back1.name, "Concurrent One");
        assert_eq!(back2.name, "Concurrent Two");
    }

    // Concurrent edit of the SAME record: both writers submit a different
    // url; the record must converge to exactly one of them (last writer
    // wins), never a torn mixture.
    let mut edit1 = cred1.clone();
    edit1.url = Some("https://one.example.com/login".to_string());
    let mut edit2 = cred1.clone();
    edit2.url = Some("https://two.example.com/login".to_string());
    let idc = cred1.id;
    let (e1, e2) = tokio::join!(
        client1.update_credential(&edit1),
        client2.update_credential(&edit2),
    );
    let out1 = e1.map(|_| ());
    let out2 = e2.map(|_| ());
    // Every outcome must be success (serialized) — a busy/conflict error
    // would also be a *predictable* outcome, but SQLite's write lock makes
    // pure success the expected shape here.
    match (&out1, &out2) {
        (Ok(()), Ok(())) => {}
        (other1, other2) => panic!(
            "concurrent edit on {} produced an unpredictable outcome: client1={other1:?} client2={other2:?}",
            rig.db_path.display()
        ),
    }
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        use persona_core::storage::CredentialRepository;
        use persona_core::Repository as _;
        let repo = CredentialRepository::new(db);
        let back = repo
            .find_by_id(&idc)
            .await
            .expect("read back the edited record")
            .unwrap_or_else(|| {
                panic!("edited record {} missing on {}", idc, rig.db_path.display())
            });
        assert!(
            back.url == Some("https://one.example.com/login".to_string())
                || back.url == Some("https://two.example.com/login".to_string()),
            "the edited record on {} must converge to exactly one writer's url (got {:?})",
            rig.db_path.display(),
            back.url
        );
    }

    // The audit trail must show both adds as successful events with the
    // right credential ids.
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT action, credential_id FROM audit_logs
             WHERE action IN ('credential_created', 'credential_updated')
               AND credential_id IN (?, ?)
             ORDER BY action",
        )
        .bind(cred1.id.to_string())
        .bind(cred2.id.to_string())
        .fetch_all(db.pool())
        .await
        .expect("read the audit trail");
        let created = rows
            .iter()
            .filter(|(action, _)| action == "credential_created")
            .count();
        assert_eq!(
            created,
            2,
            "both concurrent adds must be audited on {} (got {created:?} created rows: {rows:?})",
            rig.db_path.display()
        );
        let updated = rows
            .iter()
            .filter(|(action, _)| action == "credential_updated")
            .count();
        assert!(
            updated >= 1,
            "the concurrent edits must leave at least one audit event on {} (rows: {rows:?})",
            rig.db_path.display()
        );
    }
}

// ------------------------------------------------------------------ V1-QA-007

/// The interruption window between the business write's commit and the sync
/// capture enqueue (todo V1-QA-007). The primary write and the oplog entry
/// are separate transactions by design ("a seal failure only skips the
/// capture and never affects the primary write"), so a crash between them
/// leaves a row the next sync never learns about: the push queue is fed
/// only from `sync_oplog`, with no reconciliation scan against the item
/// tables. This rig pins that current semantics deterministically — the
/// lost-sync-coverage outcome is recorded and the recovery mechanism is
/// registered as its own task (see the todo ledger).
#[derive(Default)]
struct RecordingCapture {
    seen: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl persona_core::sync::capture::SyncCapture for RecordingCapture {
    async fn capture(
        &self,
        item_id: uuid::Uuid,
        _kind: persona_core::sync::oplog::ItemKind,
        _op: persona_core::sync::oplog::OpType,
        _ciphertext: Option<Vec<u8>>,
        _item_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    ) {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(item_id.to_string());
    }
}

#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa007_write_without_sync_capture_stays_missing_from_the_next_sync() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa007").await;
    let identity = identity_a_id(&rig);

    // Client A writes with no capture attached — the exact row/oplog state a
    // crash between the primary commit and the enqueue leaves behind.
    let client_a = desktop_host(&rig).await;
    let crashed = client_a
        .create_credential(
            identity,
            "Crash Window Item".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(persona_core::models::PasswordCredentialData {
                password: "pw-crash".to_string(),
                email: Some("alice@example.com".to_string()),
                security_questions: vec![],
            }),
        )
        .await
        .expect("client A must write the business row");

    // The row exists, but the oplog never learned about it.
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        let (ops,) =
            sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM sync_oplog WHERE item_id = ?")
                .bind(crashed.id.to_string())
                .fetch_one(db.pool())
                .await
                .expect("count oplog rows for the crash item");
        assert_eq!(
            ops,
            0,
            "the interrupted write must have no sync op on {}",
            rig.db_path.display()
        );
    }

    // The "restart": a fresh client attaches a recording capture (the next
    // sync session) and writes again. The capture sees only the NEW item —
    // the crash-window item is not enqueued retroactively, so the next
    // sync cannot converge it.
    let capture = std::sync::Arc::new(RecordingCapture::default());
    let client_b = desktop_host(&rig).await;
    client_b.attach_sync_capture(Some(capture.clone())).await;
    let fresh = client_b
        .create_credential(
            identity,
            "Post Restart Item".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(persona_core::models::PasswordCredentialData {
                password: "pw-fresh".to_string(),
                email: Some("alice@example.com".to_string()),
                security_questions: vec![],
            }),
        )
        .await
        .expect("client B must write after the restart");

    let seen = capture
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(
        seen,
        vec![fresh.id.to_string()],
        "the next sync session must see only post-restart writes on {} (crash item {} never enqueued)",
        rig.db_path.display(),
        crashed.id
    );

    // The business plane is intact: both rows read back fine — the loss is
    // sync-coverage only, which is what the recovery task must address.
    {
        let db = Database::from_file(&rig.db_path)
            .await
            .expect("reopen vault");
        use persona_core::storage::CredentialRepository;
        use persona_core::Repository as _;
        let repo = CredentialRepository::new(db);
        for (id, title) in [
            (crashed.id, "Crash Window Item"),
            (fresh.id, "Post Restart Item"),
        ] {
            let back = repo
                .find_by_id(&id)
                .await
                .expect("read back after the window")
                .unwrap_or_else(|| panic!("{title} {} missing on {}", id, rig.db_path.display()));
            assert_eq!(back.name, title);
        }
    }
}

// ------------------------------------------------------------------ V1-QA-008

/// Resident memory in kB from /proc, None when unavailable (process gone, or
/// no /proc on non-Linux unix hosts — the soak degrades to operational-only
/// assertions there).
fn proc_rss_kb(pid: u32) -> Option<i64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.trim().trim_end_matches("kB").trim().parse().ok();
        }
    }
    None
}

/// Open file-descriptor count from /proc, same availability caveat as RSS.
fn proc_fd_count(pid: u32) -> Option<usize> {
    Some(std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count())
}

fn proc_sample(pid: u32) -> Option<(i64, usize)> {
    Some((proc_rss_kb(pid)?, proc_fd_count(pid)?))
}

/// Long-run background acceptance (todo V1-QA-008): drive the three
/// long-lived faces — Bridge NMH host, Connect serve, SSH agent daemon, each
/// a real OS process — through sustained request cycles while sampling RSS
/// and open-fd counts per cycle, and assert the trends stay bounded (no
/// handle leak, no runaway memory growth, no lock-state drift). The cycle
/// count is tunable via PERSONA_QA008_CYCLES for real soak runs; the default
/// keeps CI cheap while still exercising the trend-collection machinery
/// end to end. Per-cycle samples go to the report file next to TMPDIR so an
/// anomaly is localizable to a face, a metric and a cycle.
#[tokio::test]
async fn qa008_soak_trends_memory_handles_and_lock_state_stay_bounded() {
    let rig = seed_rig("qa008").await;
    let cycles: usize = std::env::var("PERSONA_QA008_CYCLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    const WARMUP: usize = 3;
    assert!(cycles > WARMUP, "PERSONA_QA008_CYCLES must exceed {WARMUP}");

    // Connect token issued by the desktop host face, for the data-plane leg.
    let desktop = desktop_host(&rig).await;
    let (token, _row) = desktop
        .create_connect_token(
            "qa-rig-soak".to_string(),
            persona_core::connect::ConnectTokenScope {
                identities: vec![identity_a_id(&rig)],
                item_types: vec![persona_core::connect::ConnectItemType::Password],
                verbs: vec![persona_core::connect::ConnectVerb::Read],
            },
            None,
            None,
        )
        .await
        .expect("desktop host face must issue the soak token");
    drop(desktop);

    // Face 1: the Bridge NMH host subprocess.
    let mut bridge = spawn_bridge(&rig);
    let bridge_pid = bridge.id();

    // Face 2: the Connect serve subprocess (async unlock: 503 until ready).
    let mut serve = std::process::Command::new(assert_cmd::cargo::cargo_bin("persona"))
        .arg("connect")
        .arg("serve")
        .arg("--port")
        .arg("0")
        .arg("--passphrase-env")
        .arg("PERSONA_MASTER_PASSWORD")
        .current_dir(&rig.ws)
        .env("HOME", &rig.home)
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the connect serve subprocess");
    let serve_pid = serve.id();
    let port = read_serve_port(&mut serve, &rig);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (status, _) = connect_get(port, "/api/v1/connect/items", Some(&token)).await;
        if status == 200 {
            break;
        }
        assert!(
            status == 503,
            "soak connect face got an unexpected status {status} on {}",
            rig.db_path.display()
        );
        assert!(
            deadline > std::time::Instant::now(),
            "connect serve never unlocked within the deadline on {}",
            rig.db_path.display()
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // Face 3: the SSH agent daemon as a real process, resolved the way the
    // product resolves it (next to the persona binary), driven over its real
    // socket. Its pidfile is the daemon's own identity record.
    let agent_bin = {
        let exe = assert_cmd::cargo::cargo_bin("persona");
        ["persona-ssh-agent"]
            .iter()
            .filter_map(|name| {
                [
                    exe.parent().unwrap().join(name),
                    exe.parent().unwrap().join("deps").join(name),
                ]
                .into_iter()
                .find(|candidate| candidate.is_file())
            })
            .next()
            .unwrap_or_else(|| {
                panic!(
                    "persona-ssh-agent binary not found near {}; cargo build --workspace must precede the soak",
                    exe.display()
                )
            })
    };
    let agent_state = rig._dir.path().join("agent-soak-state");
    std::fs::create_dir_all(&agent_state).expect("agent soak state dir");
    let agent_socket = agent_state.join("agent.socket");
    let mut agent_child = std::process::Command::new(&agent_bin)
        .env("PERSONA_DB_PATH", &rig.db_path)
        .env("PERSONA_AGENT_SOCKET_PATH", &agent_socket)
        .env("PERSONA_AGENT_STATE_DIR", &agent_state)
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .env("HOME", &rig.home)
        .env_remove("PERSONA_AGENT_IDENTITY")
        .env_remove("PERSONA_AGENT_TEST_KEY_SEED")
        .env_remove("PERSONA_AGENT_TEST_KEY_COMMENT")
        .env_remove("PERSONA_AGENT_REQUIRE_CONFIRM")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the persona-ssh-agent daemon subprocess");
    let pid_file = agent_state.join("ssh-agent.pid");
    let agent_pid = loop {
        let parsed = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        if let Some(pid) = parsed {
            break pid;
        }
        assert!(
            agent_child.try_wait().expect("poll agent daemon").is_none(),
            "agent daemon exited before writing its pidfile on {}",
            rig.db_path.display()
        );
        assert!(
            deadline > std::time::Instant::now(),
            "agent pidfile never appeared on {}",
            rig.db_path.display()
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    let mut agent_stream = {
        let mut stream = None;
        for _ in 0..100 {
            if let Ok(s) = tokio::net::UnixStream::connect(&agent_socket).await {
                stream = Some(s);
                break;
            }
            // The daemon binds before loading keys: a connect failure can
            // mean it already died (stale binary vs. newer vault schema).
            // Surface its own words instead of a bare "socket never came up".
            if agent_child.try_wait().expect("poll agent daemon").is_some() {
                let mut stderr = String::new();
                if let Some(mut pipe) = agent_child.stderr.take() {
                    use std::io::Read as _;
                    let _ = pipe.read_to_string(&mut stderr);
                }
                panic!(
                    "agent daemon exited before serving on {} (socket {}): {}",
                    rig.db_path.display(),
                    agent_socket.display(),
                    stderr.trim()
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        stream.expect("agent client: socket never came up and the daemon is still alive")
    };

    // Sustained cycles: every face answers on every cycle, and no face drifts
    // the shared session state. Samples collected per cycle for the report.
    let mut rows: Vec<String> = Vec::with_capacity(cycles);
    let mut samples: Vec<[Option<(i64, usize)>; 3]> = Vec::with_capacity(cycles);
    for cycle in 0..cycles {
        let status = bridge_exchange(&mut bridge, "status", json!({}), &rig);
        assert_eq!(
            status["payload"]["locked"].as_bool(),
            Some(false),
            "cycle {cycle}: bridge lock state drifted on {}",
            rig.db_path.display()
        );
        let suggestions = bridge_exchange(
            &mut bridge,
            "get_suggestions",
            json!({ "origin": "https://example.com/login" }),
            &rig,
        );
        assert!(
            suggestions["ok"].as_bool() == Some(true)
                && suggestions["payload"]["items"]
                    .as_array()
                    .is_some_and(|items| !items.is_empty()),
            "cycle {cycle}: bridge suggestions broke on {}: {suggestions}",
            rig.db_path.display()
        );

        let body = sign_request_body(&rig.ssh_pub_blob, format!("soak-{cycle}").as_bytes());
        let resp = agent_exchange(&mut agent_stream, &body).await;
        assert_eq!(
            resp[0],
            SSH_AGENT_SIGN_RESPONSE,
            "cycle {cycle}: agent signing broke on {}",
            rig.db_path.display()
        );

        let (status, _) = connect_get(port, "/api/v1/connect/items", Some(&token)).await;
        assert_eq!(
            status,
            200,
            "cycle {cycle}: connect data plane broke on {}",
            rig.db_path.display()
        );

        let sample = [
            proc_sample(agent_pid),
            proc_sample(bridge_pid),
            proc_sample(serve_pid),
        ];
        let row = format!(
            "cycle {:03}  agent {:>8?}  bridge {:>8?}  connect {:>8?}  (rss_kb, open_fds)",
            cycle, sample[0], sample[1], sample[2],
        );
        eprintln!("{row}");
        rows.push(row);
        samples.push(sample);
    }

    // Trend assertions over the post-warmup window (allocator and socket
    // pools need a few cycles to reach steady state). A handle leak shows up
    // as fd counts ratcheting upward; a memory leak as sustained RSS growth.
    let faces = ["agent", "bridge", "connect"];
    if samples.iter().all(|sample| sample[0].is_some()) {
        for (face_index, face) in faces.iter().enumerate() {
            let series: Vec<(i64, usize)> = samples
                .iter()
                .filter_map(|sample| sample[face_index])
                .collect();
            let warmup_min_rss = series[..WARMUP].iter().map(|(rss, _)| *rss).min().unwrap();
            let steady = &series[WARMUP..];
            let max_rss = steady.iter().map(|(rss, _)| *rss).max().unwrap();
            let min_fds = series.iter().map(|(_, fds)| *fds).min().unwrap();
            let max_fds = series.iter().map(|(_, fds)| *fds).max().unwrap();
            assert!(
                max_rss <= warmup_min_rss * 2 + 8192,
                "{face} face memory grew beyond the soak bound: warmup min {warmup_min_rss} kB, steady max {max_rss} kB on {}",
                rig.db_path.display()
            );
            assert!(
                max_fds.saturating_sub(min_fds) <= 6,
                "{face} face handle count spread beyond the soak bound: min {min_fds}, max {max_fds} on {}",
                rig.db_path.display()
            );
        }
    } else {
        eprintln!("qa008: /proc unavailable on this host; operational trends asserted only");
    }

    // The trend record lands next to TMPDIR so anomalies stay localizable
    // after the rig's tempdir is gone; appended so repeat soaks accumulate.
    let report = std::env::temp_dir().join("persona-qa008-soak-report.txt");
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&report)
            .expect("open soak report");
        writeln!(
            file,
            "== qa008 soak {} cycles={} ==",
            chrono::Utc::now().to_rfc3339(),
            cycles
        )
        .unwrap();
        for row in &rows {
            writeln!(file, "{row}").unwrap();
        }
    }
    eprintln!("qa008: trend report at {}", report.display());

    let _ = bridge.kill();
    let _ = bridge.wait();
    let _ = serve.kill();
    let _ = serve.wait();
    let _ = agent_child.kill();
    let _ = agent_child.wait();
}

// --------------------------------------------------- V1-BACKUP-001/002/003/004

/// The backup/restore promise, pinned end to end (todos V1-BACKUP-001/002
/// define it in docs/src/{zh/,}user/security.md; V1-BACKUP-003/004 extend it
/// to attachment bodies; this test is their executable form): a real
/// `persona backup restore --file` subprocess swaps the vault; the promised
/// material (identities, credentials, attachment metadata) reads back from
/// the restored database both in place and at a brand-new path; the backup
/// ciphertext never contains attachment body plaintext (bodies ride new-format
/// backups inside the encryption container, at their at-rest bytes) and a
/// snapshot's plaintext never contains them; restore materializes the carried
/// bodies byte-identically under `<vault dir>/attachments` after the swap;
/// a corrupted body fails the restore with the original vault
/// byte-identical and no partial file left behind.
#[tokio::test]
async fn qa010_backup_restore_round_trip_and_failures_keep_the_original_vault() {
    use persona_core::backup::snapshot::{gzip_bytes, maybe_gunzip};
    use persona_core::backup::{
        create_backup_bytes_with_attachments, decrypt_bytes, encrypt_bytes,
        materialize_attachments, restore_backup_bytes, KdfParams,
    };
    use persona_core::storage::blob::{AttachmentManager, BlobStore};
    use persona_core::storage::AttachmentRepository;
    use persona_core::Repository as _;

    let fast_kdf = || KdfParams {
        mem_kib: 8 * 1024,
        iterations: 3,
        parallelism: 1,
    };
    let rig = seed_rig("qa010").await;
    let vault = rig.db_path.clone();

    // An attachment whose body lives outside the database (the blob root):
    // its metadata row rides every backup; its bytes must never appear in a
    // snapshot's plaintext.
    let body = b"attachment body bytes that must not enter the vault".to_vec();
    let body_file = rig._dir.path().join("attachment-body.bin");
    std::fs::write(&body_file, &body).expect("write the attachment body");
    let blob_root = rig._dir.path().join("blobs");
    {
        let db = Database::from_file(&vault).await.expect("open vault");
        let manager = AttachmentManager::new(
            AttachmentRepository::new(db.clone()),
            BlobStore::new(&blob_root),
        );
        manager.init().await.expect("init blob store");
        let desktop = desktop_host(&rig).await;
        let identity = identity_a_id(&rig);
        let cred = desktop
            .create_credential(
                identity,
                "Attach Host".to_string(),
                CredentialType::Password,
                SecurityLevel::High,
                &CredentialData::Password(persona_core::models::PasswordCredentialData {
                    password: "pw-attach".to_string(),
                    email: Some("alice@example.com".to_string()),
                    security_questions: vec![],
                }),
            )
            .await
            .expect("desktop host face must create the attachment host");
        manager
            .store(&body_file, cred.id, false, None)
            .await
            .expect("store the attachment body");
    }

    // The physical snapshot must not contain the body bytes (metadata only).
    {
        let db = Database::from_file(&vault).await.expect("reopen vault");
        let snapshot = rig._dir.path().join("probe-snapshot.db");
        persona_core::backup::snapshot::vault_snapshot(db.pool(), &snapshot)
            .await
            .expect("snapshot the vault");
        let raw = std::fs::read(&snapshot).expect("read the snapshot");
        assert!(
            !raw.windows(body.len()).any(|w| w == body.as_slice()),
            "attachment body bytes leaked into the physical snapshot on {}",
            rig.db_path.display()
        );
    }

    let backup_pass = "qa-rig-backup-pin";
    let ciphertext = rig._dir.path().join("qa010-backup.bin");
    {
        let db = Database::from_file(&vault).await.expect("open vault");
        let blob = create_backup_bytes_with_attachments(
            db.pool(),
            backup_pass,
            Some(fast_kdf()),
            &blob_root,
        )
        .await
        .expect("create the backup");
        std::fs::write(&ciphertext, &blob.bytes).expect("write the backup ciphertext");
        // container-level: the backup ciphertext never shows body plaintext —
        // bodies ride the v2 payload inside the PERSENC1 container
        assert!(
            !blob.bytes.windows(body.len()).any(|w| w == body.as_slice()),
            "attachment body plaintext leaked into the backup ciphertext on {}",
            rig.db_path.display()
        );
        // format-level: a v2 payload (bundle magic) carrying the body
        let plain = maybe_gunzip(&decrypt_bytes(&blob.bytes, backup_pass).expect("decrypt backup"))
            .expect("decompress the backup payload");
        assert!(
            plain.starts_with(persona_core::backup::BUNDLE_MAGIC),
            "new backups must carry the v2 bundle magic"
        );
        assert!(
            plain.windows(body.len()).any(|w| w == body.as_slice()),
            "the v2 payload must carry the body (inside the container)"
        );
    }

    // 1) Real CLI restore over the live vault path (verify-then-swap, .bak).
    let out = persona_cmd(&rig.ws, &rig.home)
        .args(["backup", "restore", "--file"])
        .arg(&ciphertext)
        .arg("--yes")
        .args(["--passphrase-env", "PERSONA_QA_BACKUP_PW"])
        .env("PERSONA_QA_BACKUP_PW", backup_pass)
        .env_remove("PERSONA_SERVER_URL")
        .env_remove("PERSONA_SERVER_TOKEN")
        .output()
        .expect("spawn persona backup restore");
    assert!(
        out.status.success(),
        "cli client (backup restore) failed on {}: {} {}",
        rig.db_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let bak = vault.with_extension("bak");
    assert!(
        bak.exists(),
        "a successful restore must keep a .bak of the previous vault on {}",
        rig.db_path.display()
    );
    assert!(
        !vault.with_extension("restore.tmp").exists(),
        "the staged restore file must not survive the swap on {}",
        rig.db_path.display()
    );

    // 1b) The carried body materialized under <vault dir>/attachments after
    //     the swap (V1-BACKUP-004): same bytes that were stored, at the
    //     metadata row's storage_path relative to that root.
    {
        let db = Database::from_file(&vault)
            .await
            .expect("open restored vault");
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT storage_path, credential_id FROM attachments WHERE is_active = 1",
        )
        .fetch_all(db.pool())
        .await
        .expect("read storage paths from the restored vault");
        assert_eq!(rows.len(), 1, "exactly the seeded attachment");
        let attachments_root = vault
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("attachments");
        let materialized = attachments_root.join(&rows[0].0);
        assert_eq!(
            std::fs::read(&materialized).unwrap_or_else(|e| panic!(
                "body must materialize at {}: {e}",
                materialized.display()
            )),
            body,
            "materialized body must be byte-identical on {}",
            rig.db_path.display()
        );
    }

    // 2) The restored vault reads back in place: identities, credentials and
    //    attachment metadata (the promised material).
    {
        let db = Database::from_file(&vault)
            .await
            .expect("reopen restored vault");
        let identity = identity_a_id(&rig);
        let attachments = sqlx::query_as::<_, (String, String, i64)>(
            "SELECT filename, mime_type, size FROM attachments WHERE credential_id = ?",
        )
        .bind(
            sqlx::query_scalar::<_, String>(
                "SELECT id FROM credentials WHERE name = 'Attach Host' LIMIT 1",
            )
            .fetch_one(db.pool())
            .await
            .expect("the attachment host credential must survive the restore"),
        )
        .fetch_all(db.pool())
        .await
        .expect("read attachment metadata from the restored vault");
        assert_eq!(attachments.len(), 1, "attachment metadata must survive");
        assert_eq!(
            attachments[0].2,
            body.len() as i64,
            "metadata size must match"
        );
        let _ = persona_core::storage::IdentityRepository::new(db.clone())
            .find_by_id(&identity)
            .await
            .expect("read identity from the restored vault")
            .unwrap_or_else(|| {
                panic!(
                    "identity {} missing from the restored vault on {}",
                    identity,
                    rig.db_path.display()
                )
            });
    }

    // 3) A brand-new path opens the same backup and reads the same material,
    //    with the staged-then-materialized two-phase flow.
    {
        let fresh = rig._dir.path().join("fresh-restore.db");
        let blob = std::fs::read(&ciphertext).expect("read the ciphertext");
        let plan =
            restore_backup_bytes(&blob, backup_pass, &fresh).expect("restore to the new path");
        assert_eq!(plan.len(), 1, "the v2 plan carries the one body");
        let fresh_root = rig._dir.path().join("fresh-attachments");
        materialize_attachments(&plan, &fresh_root).expect("materialize at the new path");
        let materialized = fresh_root.join(&plan[0].relative_path);
        assert_eq!(
            std::fs::read(&materialized).unwrap_or_else(|e| panic!(
                "body must materialize at {}: {e}",
                materialized.display()
            )),
            body,
            "new-path body must be byte-identical"
        );
        let db = Database::from_file(&fresh)
            .await
            .expect("open the new-path vault");
        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM credentials")
            .fetch_one(db.pool())
            .await
            .expect("count credentials in the new-path vault");
        assert!(
            count >= 2,
            "the new-path restore must carry the seeded credentials, got {count}"
        );
    }

    // 4) Wrong backup passphrase: the CLI fails and the vault is untouched.
    //    Baseline = the bytes the successful restore left in place.
    let vault_before = std::fs::read(&vault).expect("read the vault");
    let wrong_out = persona_cmd(&rig.ws, &rig.home)
        .args(["backup", "restore", "--file"])
        .arg(&ciphertext)
        .arg("--yes")
        .args(["--passphrase-env", "PERSONA_QA_BACKUP_PW"])
        .env("PERSONA_QA_BACKUP_PW", "definitely-wrong")
        .env_remove("PERSONA_SERVER_URL")
        .env_remove("PERSONA_SERVER_TOKEN")
        .output()
        .expect("spawn persona backup restore with a wrong passphrase");
    assert!(
        !wrong_out.status.success(),
        "a wrong backup passphrase must fail the restore on {}",
        rig.db_path.display()
    );
    assert!(
        std::fs::read(&vault).expect("read the vault").as_slice() == vault_before,
        "a failed restore must leave the vault byte-identical on {}",
        rig.db_path.display()
    );

    // 5) Corrupted input: truncated ciphertext fails the same way.
    let truncated = rig._dir.path().join("qa010-truncated.bin");
    let full = std::fs::read(&ciphertext).expect("read the ciphertext");
    std::fs::write(&truncated, &full[..full.len() / 2]).expect("write the truncated copy");
    let corrupt_out = persona_cmd(&rig.ws, &rig.home)
        .args(["backup", "restore", "--file"])
        .arg(&truncated)
        .arg("--yes")
        .args(["--passphrase-env", "PERSONA_QA_BACKUP_PW"])
        .env("PERSONA_QA_BACKUP_PW", backup_pass)
        .env_remove("PERSONA_SERVER_URL")
        .env_remove("PERSONA_SERVER_TOKEN")
        .output()
        .expect("spawn persona backup restore with corrupted input");
    assert!(
        !corrupt_out.status.success(),
        "corrupted backup input must fail the restore on {}",
        rig.db_path.display()
    );
    assert!(
        std::fs::read(&vault).expect("read the vault").as_slice() == vault_before,
        "a corrupted restore must leave the vault byte-identical on {}",
        rig.db_path.display()
    );
    assert!(
        !vault.with_extension("restore.tmp").exists(),
        "a failed restore must not leave a staged file on {}",
        rig.db_path.display()
    );

    // 5b) Corrupted attachment body (V1-BACKUP-004): a valid container around
    //     a tampered body must fail the CLI restore at the staging step —
    //     the body hash is verified before anything is written — so the
    //     original vault stays byte-identical and no body file materializes.
    {
        let decrypted = decrypt_bytes(&full, backup_pass).expect("decrypt for tampering");
        let mut plain = maybe_gunzip(&decrypted).expect("decompress for tampering");
        let last_body_byte = plain.len() - 1 - 32; // last body byte, before its sha256
        plain[last_body_byte] ^= 0xff;
        let tampered_path = rig._dir.path().join("qa010-tampered-body.bin");
        std::fs::write(
            &tampered_path,
            encrypt_bytes(&gzip_bytes(plain), backup_pass, Some(fast_kdf()))
                .expect("re-encrypt the tampered payload"),
        )
        .expect("write the tampered ciphertext");
        let body_out = persona_cmd(&rig.ws, &rig.home)
            .args(["backup", "restore", "--file"])
            .arg(&tampered_path)
            .arg("--yes")
            .args(["--passphrase-env", "PERSONA_QA_BACKUP_PW"])
            .env("PERSONA_QA_BACKUP_PW", backup_pass)
            .env_remove("PERSONA_SERVER_URL")
            .env_remove("PERSONA_SERVER_TOKEN")
            .output()
            .expect("spawn persona backup restore with a tampered body");
        assert!(
            !body_out.status.success(),
            "a tampered attachment body must fail the restore on {}",
            rig.db_path.display()
        );
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&body_out.stdout),
            String::from_utf8_lossy(&body_out.stderr)
        );
        assert!(
            combined.contains("corrupt"),
            "the tampered body must be reported as corruption, got: {combined}"
        );
        assert!(
            std::fs::read(&vault).expect("read the vault").as_slice() == vault_before,
            "a tampered-body restore must leave the vault byte-identical on {}",
            rig.db_path.display()
        );
        assert!(
            !vault.with_extension("restore.tmp").exists(),
            "a tampered-body restore must not leave a staged file on {}",
            rig.db_path.display()
        );
        // the successful earlier restore's materialized body must survive
        // untouched (no half-applied state from the failed attempt)
        let attachments_root = vault
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("attachments");
        let db = Database::from_file(&vault).await.expect("open the vault");
        let paths: Vec<(String,)> =
            sqlx::query_as("SELECT storage_path FROM attachments WHERE is_active = 1")
                .fetch_all(db.pool())
                .await
                .expect("read storage paths");
        for (storage_path,) in &paths {
            let body_file = attachments_root.join(storage_path);
            assert!(
                body_file.exists(),
                "the failed restore must not disturb materialized bodies at {}",
                body_file.display()
            );
        }
    }

    // 6) Legacy backups: an uncompressed encrypted export (no gzip) restores
    //    through the same magic-adaptive path.
    {
        let legacy = rig._dir.path().join("qa010-legacy.bin");
        let raw = b"SQLite format 3\0 legacy plain database bytes".to_vec();
        std::fs::write(
            &legacy,
            encrypt_bytes(&raw, backup_pass, Some(fast_kdf())).expect("encrypt legacy"),
        )
        .expect("write the legacy ciphertext");
        let dest = rig._dir.path().join("legacy-restore.db");
        restore_backup_bytes(
            &std::fs::read(&legacy).expect("read legacy"),
            backup_pass,
            &dest,
        )
        .expect("restore the legacy export");
        assert_eq!(
            std::fs::read(&dest).expect("read legacy restore"),
            raw,
            "the legacy export must restore byte-identical"
        );
    }
}
