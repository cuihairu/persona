use super::*;

// ---------------------------------------------------------------------------
// connect_server_* command family (start/status/stop): unlock gate + lifecycle + idempotency.
// The listener only binds 127.0.0.1:0 (OS-assigned); no external network needed.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// set_locale: same pattern as set_feature_flags (unlock gate + narrow write + full return),
// plus rejection of invalid locales.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// set_tray_locale: the stateless render channel for tray right-click menu text (the truth lives
// in the frontend i18n locale tables) -- no lock-screen gate (the menu follows the UI language
// even when locked), and a harmless no-op when no tray exists.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Err arms of connect_token_*: locked (error_with_code path) and bad DB (pure error
// path) -- the previous round-trip round only tested the Ok arm.
// ---------------------------------------------------------------------------

// ---- Account system (M2 tauri proxy layer) ----
//
// Gate semantics are of the same lineage as the sync command family: uninitialized /
// server not configured / locked states are all rejected before any network access; Bearer
// endpoints additionally require an account bearer in keyring (fail-closed). Token
// lifecycle (srp_verify writes -> create_session overwrites -> revoke_session clears via
// self-revocation, revoking another session leaves this device's token alone) is asserted
// end-to-end with a one-shot TCP fake server. The wire contract (paths/methods/Bearer
// presence/request body passthrough) is covered by core accounts::remote's 16 cases; not
// repeated here.

pub(super) struct AccountMockRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) auth: Option<String>,
    pub(super) body: String,
}

/// One-shot account-domain fake server: reads one request per connection (head +
/// Content-Length body), calls the handler for (status code, response body),
/// writes back a minimal HTTP/1.1 response, and loops until the test ends
/// (the listener lives for the thread's lifetime).
pub(super) fn spawn_account_mock<F>(handler: F) -> String
where
    F: Fn(&AccountMockRequest) -> (u16, String) + Send + 'static,
{
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                buf.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&buf).into_owned();
            let request_line = head.lines().next().unwrap_or_default().to_string();
            let auth = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .map(|l| {
                    l.split_once(':')
                        .map(|x| x.1)
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                });
            let content_length: usize = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split_once(':')?.1.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; content_length];
            if content_length > 0 {
                let _ = stream.read_exact(&mut body);
            }
            let (status, resp_body) = handler(&AccountMockRequest {
                method: request_line
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_string(),
                path: request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string(),
                auth,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
            let reason = if status == 204 { "" } else { "OK" };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}")
}

pub(super) fn decode_b64(value: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .unwrap()
}

pub(super) fn encode_b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

// ---------------------------------------------------------------------------
// Sync-group pairing command family (S1 desktop wiring)
//
// Protocol correctness belongs to core (`sync::pairing` covers all handshakes/error
// codes/tampering/end-to-end in 11 cases); here we only test host orchestration: gates
// (unlocked/not configured/already in a group), the session state machine, and group
// key landing on both ends. The relay is a hand-rolled HTTP fake relay (isomorphic with
// the core tests: in-memory bidirectional mailbox, routes identical to server
// /pairing/*, single session).
// ---------------------------------------------------------------------------

/// One-shot TCP fake relay: returns the base_url. The session_id is always `sess-1` (single-session tests).
pub(super) fn spawn_mock_pairing_relay() -> String {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    #[derive(Default)]
    struct Mailbox {
        salt: Option<Vec<u8>>,
        to_host: Vec<Vec<u8>>,
        to_guest: Vec<Vec<u8>>,
    }
    let state = Arc::new(std::sync::Mutex::new(Mailbox::default()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                buf.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&buf).into_owned();
            let request_line = head.lines().next().unwrap_or_default().to_string();
            let content_length: usize = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split_once(':').and_then(|(_, v)| v.trim().parse().ok()))
                .unwrap_or(0);
            let mut body = vec![0u8; content_length];
            if content_length > 0 {
                let _ = stream.read_exact(&mut body);
            }
            let method = request_line
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string();
            let path = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let body_str = String::from_utf8_lossy(&body).into_owned();
            use base64::Engine as _;
            let (status, resp_body) = {
                let mut st = state.lock().unwrap();
                let b64d = |v: &str| base64::engine::general_purpose::STANDARD.decode(v).unwrap();
                let b64e = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
                if method == "POST" && path == "/api/v1/pairing/sessions" {
                    let json: serde_json::Value = serde_json::from_str(&body_str).unwrap();
                    st.salt = Some(b64d(json["salt"].as_str().unwrap()));
                    (
                        201,
                        r#"{"session_id":"sess-1","expires_in_secs":600}"#.to_string(),
                    )
                } else if method == "GET" && path == "/api/v1/pairing/sessions/sess-1" {
                    let json = serde_json::json!({
                        "salt": b64e(st.salt.as_deref().unwrap_or_default()),
                        "expires_in_secs": 600,
                        "to_host_len": st.to_host.len() as i64,
                        "to_guest_len": st.to_guest.len() as i64,
                    });
                    (200, json.to_string())
                } else if path.ends_with("/messages/to-host") && method == "POST" {
                    let json: serde_json::Value = serde_json::from_str(&body_str).unwrap();
                    st.to_host.push(b64d(json["payload"].as_str().unwrap()));
                    (202, "{}".to_string())
                } else if path.ends_with("/messages/to-guest") && method == "POST" {
                    let json: serde_json::Value = serde_json::from_str(&body_str).unwrap();
                    st.to_guest.push(b64d(json["payload"].as_str().unwrap()));
                    (202, "{}".to_string())
                } else if path.ends_with("/messages/to-host") {
                    let msgs: Vec<String> = st.to_host.drain(..).map(|m| b64e(&m)).collect();
                    (200, serde_json::json!({ "messages": msgs }).to_string())
                } else if path.ends_with("/messages/to-guest") {
                    let msgs: Vec<String> = st.to_guest.drain(..).map(|m| b64e(&m)).collect();
                    (200, serde_json::json!({ "messages": msgs }).to_string())
                } else if method == "DELETE" {
                    (204, String::new())
                } else {
                    (404, String::new())
                }
            };
            let reason = if status == 204 { "" } else { "OK" };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}")
}

/// Write sync config into an already-initialized vault (server_url points at the given address).
pub(super) async fn set_sync_server_url(
    _app: &tauri::App<tauri::test::MockRuntime>,
    db_path: &str,
    url: &str,
) {
    use persona_core::models::SyncConfig;
    use persona_core::storage::{Database, Repository, WorkspaceRepository};
    let db = Database::from_file(db_path).await.unwrap();
    let workspace_path = crate::commands::workspace_path_for_db_path(db_path);
    let repo = WorkspaceRepository::new(db.clone());
    let mut ws = crate::commands::ensure_workspace_for_path(&db, &workspace_path)
        .await
        .unwrap();
    ws.settings.sync = Some(SyncConfig {
        enabled: true,
        server_url: url.to_string(),
        server_token: String::new(),
        cloud_drive_dir: None,
        sync_transport: persona_core::SyncTransport::default(),
    });
    ws.touch();
    repo.update(&ws).await.unwrap();
}
