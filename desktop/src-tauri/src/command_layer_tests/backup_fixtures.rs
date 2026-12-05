use super::*;

// ---- S5 self-rescue hatch: full-vault encrypted backup file export (backup_export_to_file) ----

// ---- S5 self-rescue hatch: restore the whole vault from a local file (backup_restore_from_file) ----

// ---------------------------------------------------------------------------
// S5-d server ciphertext vault (persona-server /api/v1/backups desktop wiring)
//
// Protocol correctness belongs to core (BackupClient) and the server
// (backups.rs E2E); here we only test the host orchestration: gates
// (uninitialized/unconfigured/locked), snapshot+push+evidence writeback, list
// mapping, download -> staged DB swap (same semantics as file restore), and
// delete idempotency. The relay is a hand-rolled TCP fake server (isomorphic
// with the pairing relay fake: Bearer validation + single in-memory backup slot).
// ---------------------------------------------------------------------------

/// In-memory single-slot fake backup server: returns the base_url. The backup ID is
/// always `bk-1` (push overwrites, 404 after delete); the Bearer token is always
/// `tok-persona-1` (a mismatch returns a 401 envelope).
pub(super) fn spawn_mock_backup_server() -> String {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    struct Stub {
        body: Option<Vec<u8>>,
        deleted: bool,
    }
    let state = Arc::new(std::sync::Mutex::new(Stub {
        body: None,
        deleted: false,
    }));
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
            let auth = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();

            let mut st = state.lock().unwrap();
            let meta = |bytes: &[u8], id: &str| {
                serde_json::json!({
                    "id": id,
                    "device_name": "stub-device",
                    "size_bytes": bytes.len() as i64,
                    "sha256": sha256_hex(bytes),
                    "created_at": "2026-10-08T00:00:00Z",
                })
            };
            let err = |code: &str, message: &str| {
                serde_json::json!({ "error": { "code": code, "message": message } })
                    .to_string()
                    .into_bytes()
            };
            let (status, content_type, resp_body, etag): (u16, &'static str, Vec<u8>, String) =
                if auth != "Bearer tok-persona-1" {
                    (
                        401,
                        "application/json",
                        err("unauthorized", "bad token"),
                        String::new(),
                    )
                } else if method == "POST" && path == "/api/v1/backups" {
                    st.body = Some(body.clone());
                    st.deleted = false;
                    let mut json = meta(&body, "bk-1");
                    json["deduplicated"] = serde_json::json!(false);
                    (
                        201,
                        "application/json",
                        json.to_string().into_bytes(),
                        String::new(),
                    )
                } else if method == "GET" && path.starts_with("/api/v1/backups?") {
                    let items: Vec<serde_json::Value> = match st.body.as_ref() {
                        Some(bytes) if !st.deleted => vec![meta(bytes, "bk-1")],
                        _ => vec![],
                    };
                    let json = serde_json::json!({ "backups": items, "next_cursor": null });
                    (
                        200,
                        "application/json",
                        json.to_string().into_bytes(),
                        String::new(),
                    )
                } else if method == "GET" && path == "/api/v1/backups/bk-1" {
                    match st.body.as_ref() {
                        Some(bytes) if !st.deleted => {
                            let etag = format!("ETag: \"{}\"\r\n", sha256_hex(bytes));
                            (200, "application/octet-stream", bytes.clone(), etag)
                        }
                        _ => (
                            404,
                            "application/json",
                            err("not_found", "no such backup"),
                            String::new(),
                        ),
                    }
                } else if method == "DELETE" && path == "/api/v1/backups/bk-1" {
                    if st.deleted {
                        (
                            404,
                            "application/json",
                            err("not_found", "no such backup"),
                            String::new(),
                        )
                    } else {
                        st.deleted = true;
                        (204, "application/json", Vec::new(), String::new())
                    }
                } else {
                    (
                        404,
                        "application/json",
                        err("not_found", "no such route"),
                        String::new(),
                    )
                };
            drop(st);

            let reason = match status {
                201 => "Created",
                204 => "No Content",
                401 => "Unauthorized",
                404 => "Not Found",
                _ => "OK",
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n{etag}Content-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            if !resp_body.is_empty() {
                let _ = stream.write_all(&resp_body);
            }
        }
    });
    format!("http://{addr}")
}

/// S5-d prerequisite: the sync config points at the fake server (URL into settings, token into keyring).
pub(super) async fn configure_backup_server(
    app: &tauri::App<tauri::test::MockRuntime>,
    base_url: &str,
    token: &str,
) {
    let resp = set_sync_config(
        true,
        base_url.to_string(),
        token.to_string(),
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "set_sync_config: {:?}", resp.error);
}
