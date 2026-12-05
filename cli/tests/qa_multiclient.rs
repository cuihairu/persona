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

#[path = "qa_multiclient/backup.rs"]
mod backup;
#[path = "qa_multiclient/connect.rs"]
mod connect;
#[path = "qa_multiclient/identity.rs"]
mod identity;
#[path = "qa_multiclient/soak.rs"]
mod soak;
#[path = "qa_multiclient/sync.rs"]
mod sync;
#[path = "qa_multiclient/unlock.rs"]
mod unlock;
#[path = "qa_multiclient/writes.rs"]
mod writes;

use connect::{connect_get, identity_a_id, read_serve_port};
