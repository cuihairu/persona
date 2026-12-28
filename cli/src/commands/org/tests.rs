//! Tests for the `persona org` surface: the clap shape, the token resolution
//! (fail-closed), the active-vault persistence round trip, the fingerprint
//! ceremony gates, and the vault scoping that a later `sync now` must target.

use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Result};
use base64::Engine as _;
use clap::Parser as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::commands::sync::session::{open_session_for_target, CliSyncSession};
use crate::config::CliConfig;
use persona_core::multi_vault::VaultTarget;
use persona_core::sync::device::DeviceIdentity;
use uuid::Uuid;

fn tmp_config() -> (tempfile::TempDir, CliConfig) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = CliConfig::default();
    config.workspace.path = dir.path().to_path_buf();
    (dir, config)
}

/// One captured HTTP request (method/path/headers/body).
#[derive(Clone, Debug)]
struct Captured {
    method: String,
    path: String,
    auth: Option<String>,
    vault: Option<String>,
    body: String,
}

type Handler = Arc<dyn Fn(&Captured) -> (u16, String) + Send + Sync>;

struct OrgServer {
    base: String,
    seen: Arc<Mutex<Vec<Captured>>>,
}

async fn spawn_org_server(handler: Handler) -> OrgServer {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = seen.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let seen_bg = seen_bg.clone();
            tokio::spawn(async move {
                if let Some(req) = read_request(&mut stream).await {
                    seen_bg.lock().unwrap().push(req.clone());
                    let (status, body) = handler(&req);
                    let reason = match status {
                        200 => "OK",
                        201 => "Created",
                        204 => "No Content",
                        400 => "Bad Request",
                        401 => "Unauthorized",
                        403 => "Forbidden",
                        404 => "Not Found",
                        409 => "Conflict",
                        _ => "Status",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len(),
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });
    OrgServer {
        base: format!("http://{addr}"),
        seen,
    }
}

async fn read_request(stream: &mut TcpStream) -> Option<Captured> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let head_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let header_val = |name: &str| {
        head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.eq_ignore_ascii_case(name)).then(|| v.trim().to_string())
        })
    };
    let content_length: usize = header_val("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
    let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
    Some(Captured {
        method: parts.next().unwrap_or_default().to_string(),
        path: parts.next().unwrap_or_default().to_string(),
        auth: header_val("authorization"),
        vault: header_val("x-persona-vault"),
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// The full settings JSON (every field without a serde default is present, so
/// the settings row parses instead of silently falling back to defaults —
/// `features` is omitted deliberately: its fields have no per-key defaults,
/// and `{}` would fail the whole parse).
fn base_settings() -> serde_json::Value {
    serde_json::json!({
        "encryption_enabled": true,
        "auto_backup_hours": 24,
        "backup_retention_count": 7,
        "session_timeout_seconds": 3600,
        "require_confirmation": true,
        "default_identity_type": "personal",
        "sync_methods": {"cross_device_sync": true, "account_sync": false},
        "active_vault": null,
    })
}

/// Replace the workspace row bound to this vault path (delete-first: the
/// settings JSON is the single source of truth for the row under test).
async fn install_workspace(config: &CliConfig, settings: serde_json::Value) -> Result<()> {
    let db = persona_core::Database::from_file(config.get_database_path())
        .await
        .map_err(|e| anyhow!("db: {e}"))?;
    db.migrate().await.map_err(|e| anyhow!("migrate: {e}"))?;
    let path = config.workspace.path.to_string_lossy().to_string();
    sqlx::query("DELETE FROM workspaces WHERE path = ?")
        .bind(&path)
        .execute(db.pool())
        .await
        .map_err(|e| anyhow!("delete: {e}"))?;
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO workspaces (id, name, path, created_at, updated_at, is_active, active_identity_id, settings)
           VALUES (?, 'test', ?, ?, ?, 1, NULL, ?)"#,
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&path)
    .bind(&now)
    .bind(&now)
    .bind(settings.to_string())
    .execute(db.pool())
    .await
    .map_err(|e| anyhow!("insert: {e}"))?;
    Ok(())
}

/// Patch `settings.sync.server_url` in place (the unlock-free read the sync
/// commands and the org connection resolution share).
async fn install_server_url(config: &CliConfig, url: &str) -> Result<()> {
    let db = persona_core::Database::from_file(config.get_database_path())
        .await
        .map_err(|e| anyhow!("db: {e}"))?;
    db.migrate().await.map_err(|e| anyhow!("migrate: {e}"))?;
    let path = config.workspace.path.to_string_lossy().to_string();
    let existing: Option<String> =
        sqlx::query_scalar::<_, String>("SELECT settings FROM workspaces WHERE path = ?")
            .bind(&path)
            .fetch_optional(db.pool())
            .await
            .map_err(|e| anyhow!("read: {e}"))?;
    let Some(existing) = existing else {
        return Ok(());
    };
    let mut settings: serde_json::Value =
        serde_json::from_str(&existing).unwrap_or(serde_json::Value::Null);
    // A complete `SyncConfig` — writing only `server_url` would make the whole
    // settings row fail to deserialize and silently fall back to defaults
    // (dropping the account binding under test).
    settings["sync"] = serde_json::json!({
        "enabled": true,
        "server_url": url,
        "server_token": "",
        "cloud_drive_dir": null,
        "sync_transport": "server",
    });
    sqlx::query("UPDATE workspaces SET settings = ? WHERE path = ?")
        .bind(settings.to_string())
        .bind(&path)
        .execute(db.pool())
        .await
        .map_err(|e| anyhow!("update: {e}"))?;
    Ok(())
}

/// Set the active vault selector through the same persistence path the
/// command uses (`workspaces.settings.active_vault`).
async fn set_active_vault(config: &CliConfig, selector: Option<&str>) -> Result<()> {
    let new_target = match selector {
        Some(s) => VaultTarget::from_selector_header(s)?,
        None => VaultTarget::Personal,
    };
    let db = fingerprint::open_db(config).await?;
    let workspace_path = config.workspace.path.to_string_lossy().to_string();
    target::write_active_target(&db, &workspace_path, &new_target).await
}

/// Install the workspace row + account binding + hosted account public key row
/// used by the fingerprint ceremony tests (all values public; no secret material).
async fn install_account_key(config: &CliConfig, account_id: &str, public_key: &[u8; 32]) {
    let mut settings = base_settings();
    settings["sync"] = serde_json::json!({
        "enabled": true,
        "server_url": "http://127.0.0.1:9",
        "server_token": "",
        "cloud_drive_dir": null,
        "sync_transport": "server",
    });
    settings["account"] = serde_json::json!({"account_id": account_id, "username": "invitee"});
    install_workspace(config, settings)
        .await
        .expect("install workspace");
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO account_keys (account_id, item_id, public_key, ciphertext, wrapped_item_key, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(account_id)
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(public_key.as_slice())
    .bind(vec![0u8; 16])
    .bind(vec![0u8; 16])
    .bind(&now)
    .bind(&now)
    .execute(
        persona_core::Database::from_file(config.get_database_path())
            .await
            .unwrap()
            .pool(),
    )
    .await
    .unwrap();
}

fn scripted(answer: bool) -> crate::utils::prompt::scripted::ScriptedUi {
    crate::utils::prompt::scripted::ScriptedUi::new().confirm(answer)
}

fn connect_client(base: &str) -> persona_core::multi_vault::OrgApiClient {
    let conn = connect::OrgConnection {
        server_url: base.to_string(),
        token: "sess-tok".to_string(),
    };
    connect::client_for(&conn).expect("client")
}

fn org_json(id: &str, name: &str, kind: &str, status: &str, role: &str, my_status: &str) -> String {
    serde_json::json!({
        "id": id, "name": name, "kind": kind, "status": status,
        "key_epoch": 1, "my_role": role, "my_status": my_status
    })
    .to_string()
}

#[test]
fn clap_surface_parses() {
    for argv in [
        vec!["persona", "org", "list"],
        vec!["persona", "org", "collections", "org-1"],
        vec!["persona", "org", "members", "org-1"],
        vec!["persona", "org", "switch", "personal"],
        vec!["persona", "org", "switch", "org-1", "--force"],
        vec!["persona", "org", "confirm", "org-1"],
        vec!["persona", "org", "confirm", "org-1", "--yes"],
        vec![
            "persona",
            "org",
            "confirm-member",
            "org-1",
            "--member",
            "acct-2",
            "--public-key",
            "0102030405060708091011121314151617181920212223242526272829303132",
            "--yes",
        ],
    ] {
        let label = format!("{argv:?}");
        let cli = crate::Cli::try_parse_from(argv)
            .unwrap_or_else(|e| panic!("`{label}` should parse: {e:?}"));
        assert!(
            matches!(cli.command, crate::Commands::Org(_)),
            "`{label}` should dispatch to org"
        );
    }
}

#[test]
fn token_resolution_prefers_the_account_entry_and_fails_closed() {
    // Missing both → explicit error (never an anonymous request).
    let err = connect::resolve_token(|_| Ok(None)).unwrap_err();
    assert!(err.to_string().contains("org_not_authenticated"), "{err}");

    // The sync token alone is accepted (it may carry an SRP/session token).
    let token = connect::resolve_token(|service| {
        Ok(
            (service == crate::commands::sync::keyring::KEYRING_SERVICE_SYNC_TOKEN)
                .then(|| "sync-tok".to_string()),
        )
    })
    .unwrap();
    assert_eq!(token, "sync-tok");

    // A blank account token falls through to the sync token.
    let token = connect::resolve_token(|service| {
        Ok(match service {
            connect::KEYRING_SERVICE_ACCOUNT => Some("   ".to_string()),
            crate::commands::sync::keyring::KEYRING_SERVICE_SYNC_TOKEN => {
                Some("sync-tok".to_string())
            }
            _ => None,
        })
    })
    .unwrap();
    assert_eq!(token, "sync-tok");

    // The account token wins whenever it is present.
    let token = connect::resolve_token(|service| {
        Ok(match service {
            connect::KEYRING_SERVICE_ACCOUNT => Some("acct-tok".to_string()),
            crate::commands::sync::keyring::KEYRING_SERVICE_SYNC_TOKEN => {
                Some("sync-tok".to_string())
            }
            _ => None,
        })
    })
    .unwrap();
    assert_eq!(token, "acct-tok");
}

#[test]
fn fingerprint_and_public_key_parsing_fail_closed() {
    use sha2::{Digest, Sha256};
    let key = [0xABu8; 32];
    let fp = fingerprint::fingerprint(&key);
    let digest = hex::encode(Sha256::digest(key));
    // 16 groups of 4 hex chars separated by 15 spaces.
    assert_eq!(fp.len(), digest.len() + 15);
    assert_eq!(fp.chars().filter(|c| *c == ' ').count(), 15);
    assert!(fp.chars().all(|c| c.is_ascii_hexdigit() || c == ' '));

    // Hex and base64 forms of the same key round trip to the same bytes.
    assert_eq!(
        fingerprint::parse_public_key(&hex::encode(key)).unwrap(),
        key
    );
    assert_eq!(
        fingerprint::parse_public_key(&base64::engine::general_purpose::STANDARD.encode(key))
            .unwrap(),
        key
    );

    // Everything malformed refuses — never truncated or zero-padded.
    for bad in [
        "",
        "zz",
        "a".repeat(63).as_str(),
        "a".repeat(65).as_str(),
        &"0".repeat(62),
    ] {
        assert!(
            fingerprint::parse_public_key(bad).is_err(),
            "{bad:?} must be rejected"
        );
    }
    // Right length, wrong alphabet: rejected.
    assert!(fingerprint::parse_public_key(&"z".repeat(64)).is_err());
}

#[tokio::test]
async fn active_target_round_trips_and_rejects_junk() {
    let (_dir, config) = tmp_config();
    install_workspace(&config, base_settings()).await.unwrap();

    let db = fingerprint::open_db(&config).await.unwrap();
    let workspace_path = config.workspace.path.to_string_lossy().to_string();

    // Unset = personal (the default).
    assert_eq!(
        target::read_active_target(&db, &workspace_path)
            .await
            .unwrap(),
        VaultTarget::Personal
    );

    // An org target round-trips.
    let org = VaultTarget::org("org-77").unwrap();
    target::write_active_target(&db, &workspace_path, &org)
        .await
        .unwrap();
    assert_eq!(
        target::read_active_target(&db, &workspace_path)
            .await
            .unwrap(),
        org
    );

    // Personal is a valid downgrade.
    target::write_active_target(&db, &workspace_path, &VaultTarget::Personal)
        .await
        .unwrap();
    assert_eq!(
        target::read_active_target(&db, &workspace_path)
            .await
            .unwrap(),
        VaultTarget::Personal
    );

    // A malformed stored selector fails closed instead of silently
    // falling back to personal ("vault:weird" is neither "personal" nor
    // "org:<org_id>").
    let mut junk = base_settings();
    junk["active_vault"] = serde_json::json!("vault:weird");
    install_workspace(&config, junk).await.unwrap();
    let err = target::read_active_target(&db, &workspace_path)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("org_state_corrupted"), "{err}");
}

#[tokio::test]
async fn confirm_invitation_flows_require_the_fingerprint_anchor() {
    let (_dir, config) = tmp_config();
    let org_id = "org-1";
    let org = org_json(org_id, "Acme", "team", "active", "user", "invited");
    let already = org_json(org_id, "Acme", "team", "active", "user", "confirmed");
    let public_key = [7u8; 32];

    // Phase 1: no account key hosted on this device. The ceremony refuses
    // BEFORE any accept is sent — accepting without a hosted key would hand
    // the confirmer nothing to verify.
    let server = spawn_org_server(Arc::new(move |req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.ends_with("/api/v1/orgs/org-1") => (200, org.clone()),
            ("POST", p) if p.ends_with("/members/accept") => (200, r#"{"ok":true}"#.to_string()),
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }
    }))
    .await;
    let mut settings = base_settings();
    settings["account"] = serde_json::json!({"account_id": "acct-1", "username": "invitee"});
    install_workspace(&config, settings).await.unwrap();
    install_server_url(&config, &server.base).await.unwrap();
    let err = confirm::confirm_with_client(
        &connect_client(&server.base),
        &config,
        org_id,
        true,
        &scripted(true),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("org_no_account_key"), "{err}");
    assert_eq!(
        server
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/members/accept"))
            .count(),
        0,
        "nothing may be sent before the anchor exists"
    );

    // Phase 2: with the hosted key + `--yes`, the accept lands exactly once.
    install_account_key(&config, "acct-1", &public_key).await;
    install_server_url(&config, &server.base).await.unwrap();
    confirm::confirm_with_client(
        &connect_client(&server.base),
        &config,
        org_id,
        true,
        &scripted(true),
    )
    .await
    .expect("confirmed the invitation");
    assert_eq!(
        server
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/members/accept"))
            .count(),
        1
    );

    // Declining the prompt sends nothing.
    confirm::confirm_with_client(
        &connect_client(&server.base),
        &config,
        org_id,
        false,
        &scripted(false),
    )
    .await
    .expect("cancelling is not an error");
    assert_eq!(
        server
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/members/accept"))
            .count(),
        1
    );

    // An already-confirmed membership is idempotent: no accept is redone.
    let already_server = spawn_org_server(Arc::new(move |req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.ends_with("/api/v1/orgs/org-1") => (200, already.clone()),
            ("POST", p) if p.ends_with("/members/accept") => (200, r#"{"ok":true}"#.to_string()),
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }
    }))
    .await;
    install_server_url(&config, &already_server.base)
        .await
        .unwrap();
    confirm::confirm_with_client(
        &connect_client(&already_server.base),
        &config,
        org_id,
        true,
        &scripted(true),
    )
    .await
    .expect("already confirmed is a no-op");
    assert_eq!(
        already_server
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/members/accept"))
            .count(),
        0
    );
}

#[tokio::test]
async fn switch_persists_a_verified_org_and_refuses_the_rest() {
    let (_dir, config) = tmp_config();
    install_workspace(&config, base_settings()).await.unwrap();
    install_server_url(&config, "http://127.0.0.1:9")
        .await
        .unwrap();
    let orgs = serde_json::json!({
        "orgs": [
            {"id": "org-ok", "name": "OK", "kind": "team", "status": "active", "key_epoch": 2, "my_role": "admin", "my_status": "confirmed"},
            {"id": "org-pending", "name": "Pending", "kind": "family", "status": "active", "key_epoch": 1, "my_role": "user", "my_status": "accepted"},
            {"id": "org-frozen", "name": "Frozen", "kind": "enterprise", "status": "suspended", "key_epoch": 1, "my_role": "admin", "my_status": "confirmed"}
        ]
    })
    .to_string();
    let server = spawn_org_server(Arc::new(move |req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/v1/orgs") => (200, orgs.clone()),
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }
    }))
    .await;
    install_server_url(&config, &server.base).await.unwrap();
    let client = connect_client(&server.base);

    // Personal: never touches the server, always works.
    switch::switch_verified(None, &config, VaultTarget::Personal, true, &scripted(false))
        .await
        .expect("personal switches offline");
    assert!(server.seen.lock().unwrap().is_empty());

    // Confirmed + active org: persisted.
    switch::switch_verified(
        Some(&client),
        &config,
        VaultTarget::org("org-ok").unwrap(),
        true,
        &scripted(false),
    )
    .await
    .expect("confirmed org switches");
    let db = fingerprint::open_db(&config).await.unwrap();
    let workspace_path = config.workspace.path.to_string_lossy().to_string();
    assert_eq!(
        target::read_active_target(&db, &workspace_path)
            .await
            .unwrap(),
        VaultTarget::org("org-ok").unwrap()
    );

    // Unconfirmed membership: refused, and the stored selection is untouched.
    let err = switch::switch_verified(
        Some(&client),
        &config,
        VaultTarget::org("org-pending").unwrap(),
        true,
        &scripted(false),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("org_membership_not_confirmed"),
        "{err}"
    );
    assert_eq!(
        target::read_active_target(&db, &workspace_path)
            .await
            .unwrap(),
        VaultTarget::org("org-ok").unwrap(),
        "a failed switch must not change the stored target"
    );

    // Suspended org: refused.
    let err = switch::switch_verified(
        Some(&client),
        &config,
        VaultTarget::org("org-frozen").unwrap(),
        true,
        &scripted(false),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("org_not_active"), "{err}");

    // Unknown org id: refused.
    let err = switch::switch_verified(
        Some(&client),
        &config,
        VaultTarget::org("org-gone").unwrap(),
        true,
        &scripted(false),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("org_not_a_member"), "{err}");
}

#[tokio::test]
async fn switch_prompt_decline_changes_nothing() {
    let (_dir, config) = tmp_config();
    let server = spawn_org_server(Arc::new(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/orgs") => (
            200,
            serde_json::json!({
                "orgs": [
                    {"id": "org-ok", "name": "OK", "kind": "team", "status": "active", "key_epoch": 2, "my_role": "admin", "my_status": "confirmed"}
                ]
            })
            .to_string(),
        ),
        _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
    }))
    .await;
    install_server_url(&config, &server.base).await.unwrap();
    let client = connect_client(&server.base);

    switch::switch_verified(
        Some(&client),
        &config,
        VaultTarget::org("org-ok").unwrap(),
        false,
        &scripted(false),
    )
    .await
    .expect("declining is not an error");

    let db = fingerprint::open_db(&config).await.unwrap();
    let workspace_path = config.workspace.path.to_string_lossy().to_string();
    assert_eq!(
        target::read_active_target(&db, &workspace_path)
            .await
            .unwrap(),
        VaultTarget::Personal
    );
    // Only the roster read happened — no other server call.
    assert_eq!(server.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn confirm_member_verification_gate_refuses_bad_states() {
    let members_ok = serde_json::json!({
        "members": [
            {"account_id": "acct-2", "username": "invitee", "role": "user", "status": "accepted", "has_public_key": true, "has_key_envelope": false}
        ]
    })
    .to_string();
    let owner_org = org_json("org-1", "Acme", "team", "active", "owner", "confirmed");
    let server = spawn_org_server(Arc::new(move |req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.ends_with("/api/v1/orgs/org-1/members") => (200, members_ok.clone()),
            ("GET", p) if p.ends_with("/api/v1/orgs/org-1") => (200, owner_org.clone()),
            ("PUT", p) if p.ends_with("/api/v1/orgs/org-1/members/acct-2/confirm") => {
                (200, r#"{"ok":true}"#.to_string())
            }
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }
    }))
    .await;
    let client = connect_client(&server.base);

    // Owner + accepted member: passes the gate (the seal + upload follow in
    // the real command, whose input-validation cases are covered above).
    let (org, member) = confirm::verify_member_for_confirmation(&client, "org-1", "acct-2")
        .await
        .expect("valid confirmation");
    assert_eq!(member.account_id, "acct-2");
    assert_eq!(org.my_role, "owner");

    // A member that has not accepted yet: refused.
    let members_invited = serde_json::json!({
        "members": [
            {"account_id": "acct-2", "username": "invitee", "role": "user", "status": "invited"}
        ]
    })
    .to_string();
    let owner_org2 = org_json("org-1", "Acme", "team", "active", "owner", "confirmed");
    let server2 = spawn_org_server(Arc::new(move |req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.ends_with("/api/v1/orgs/org-1/members") => {
                (200, members_invited.clone())
            }
            ("GET", p) if p.ends_with("/api/v1/orgs/org-1") => (200, owner_org2.clone()),
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }
    }))
    .await;
    let err =
        confirm::verify_member_for_confirmation(&connect_client(&server2.base), "org-1", "acct-2")
            .await
            .unwrap_err();
    assert!(err.to_string().contains("org_member_not_accepted"), "{err}");

    // Not in the roster: refused.
    let err = confirm::verify_member_for_confirmation(&client, "org-1", "ghost")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("org_member_not_found"), "{err}");

    // A non-owner caller: refused (fail closed on role).
    let plain = org_json("org-1", "Acme", "team", "active", "user", "confirmed");
    let server3 = spawn_org_server(Arc::new(move |req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.ends_with("/api/v1/orgs/org-1") => (200, plain.clone()),
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }
    }))
    .await;
    let err =
        confirm::verify_member_for_confirmation(&connect_client(&server3.base), "org-1", "acct-2")
            .await
            .unwrap_err();
    assert!(err.to_string().contains("org_forbidden"), "{err}");
}

/// The confirm PUT carries the sealed envelope in its body (base64) and the
/// bearer — captured here so the wire shape is asserted, not just the route.
#[tokio::test]
async fn confirm_member_put_carries_the_envelope() {
    let envelope_b64 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 80]);
    let server = spawn_org_server(Arc::new(|req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("PUT", p) if p.ends_with("/api/v1/orgs/org-1/members/acct-2/confirm") => {
                (200, r#"{"ok":true}"#.to_string())
            }
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }
    }))
    .await;
    let client = connect_client(&server.base);
    client
        .confirm_member("org-1", "acct-2", &envelope_b64)
        .await
        .expect("the envelope uploads");
    let seen = server.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let req = &seen[0];
    assert!(
        req.body
            .contains(&format!("\"key_envelope\":\"{envelope_b64}\"")),
        "{req:?}"
    );
    assert_eq!(req.auth.as_deref(), Some("Bearer sess-tok"), "{req:?}");
}

#[tokio::test]
async fn confirm_member_input_validation_fails_closed() {
    let (_dir, config) = tmp_config();
    install_workspace(&config, base_settings()).await.unwrap();
    install_server_url(&config, "http://127.0.0.1:9")
        .await
        .unwrap();
    let ui = &scripted(true);

    // An empty --member never reaches the server.
    let err = confirm::confirm_member(&config, "org-1", "   ", &hex::encode([1u8; 32]), true, ui)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("--member must not be empty"),
        "{err}"
    );

    // A malformed public key refuses before anything is sent.
    let err = confirm::confirm_member(&config, "org-1", "acct-2", "not-a-key", true, ui)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("malformed public key"), "{err}");

    // Past input validation the command fails closed on credentials (no
    // keyring token here) rather than touching key material.
    let err = confirm::confirm_member(
        &config,
        "org-1",
        "acct-2",
        &hex::encode([1u8; 32]),
        true,
        ui,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    if msg.contains("keyring_unavailable") {
        // The environment has no usable OS keyring: the command failed closed
        // for the right reason; the credential-dependent assertions are moot.
        return;
    }
    assert!(
        msg.contains("org_not_authenticated")
            || msg.contains("org_not_found")
            || msg.contains("org_forbidden"),
        "{msg}"
    );
}

/// A `sync now` after `org switch` must build a session scoped to the
/// selected vault: the header is present on every request of the org session
/// and absent from the personal one. The token reader seam is injected so
/// no keyring access is needed (headless Linux CI has no default store).
#[tokio::test]
async fn session_targeting_follows_the_persisted_vault() {
    let (_dir, config) = tmp_config();
    let identity = DeviceIdentity::generate("device-a")
        .unwrap()
        .with_device_id(Uuid::new_v4());

    // The org vault surface on the server: the group-key envelope is sealed to
    // this device and served to whichever vault the request is scoped to.
    let sealed = persona_core::sync::envelope::seal_group_key(
        &[0x11u8; 32],
        identity.key_pair.public_bytes(),
    )
    .unwrap();
    let sealed_b64 = base64::engine::general_purpose::STANDARD.encode(&sealed);
    let device_id = identity.device_id.to_string();
    let server = spawn_org_server(Arc::new(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/sync/group-keys") => (
            200,
            format!(
                r#"{{"keys":[{{"device_id":"{device_id}","envelope":"{sealed_b64}","sealed_by":"{device_id}","created_at":"2026-01-01T00:00:00Z"}}],"epoch":0}}"#
            ),
        ),
        ("GET", "/api/v1/sync/oplog") => (200, r#"{"ops":[],"next_cursor":null}"#.to_string()),
        ("POST", "/api/v1/sync/oplog") => (200, r#"{"accepted":0,"duplicates":0}"#.to_string()),
        ("GET", "/api/v1/sync/status") => (200, r#"{"head_seq":0}"#.to_string()),
        ("GET", "/api/v1/sync/devices") => (200, r#"{"devices":[]}"#.to_string()),
        _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
    }))
    .await;
    install_server_url(&config, &server.base).await.unwrap();
    install_workspace(&config, base_settings())
        .await
        .expect("workspace row for the active-vault persistence");

    let db_path = config.get_database_path();
    let db = persona_core::Database::from_file(&db_path).await.unwrap();
    db.migrate().await.unwrap();

    // Personal: no account token needed and no vault header at all.
    let session: CliSyncSession = open_session_for_target(
        &db,
        &identity,
        &server.base,
        "sync-tok",
        None,
        &db_path,
        Box::new(|| false),
    )
    .await
    .expect("personal session assembles");
    session.status().await.expect("personal status");
    let seen = server.seen.lock().unwrap().clone();
    assert!(
        seen.iter().all(|r| r.vault.is_none()),
        "personal requests must carry no vault selector: {seen:?}"
    );

    // Org: the account token is required; without it the session refuses
    // (fail closed) instead of silently syncing into the personal vault.
    set_active_vault(&config, Some("org:org-42")).await.unwrap();
    let session_result = open_session_for_target(
        &db,
        &identity,
        &server.base,
        "sync-tok",
        Some(Box::new(|_service: &str| -> Result<Option<String>> {
            Ok(None)
        })),
        &db_path,
        Box::new(|| false),
    )
    .await;
    let err = match session_result {
        // `SyncSession` is not `Debug`, so the Err is extracted by matching.
        Err(err) => err,
        Ok(_) => panic!("the org session must refuse without an account token"),
    };
    assert!(err.to_string().contains("org_not_authenticated"), "{err}");

    // With the account token: every request of the org session is scoped to
    // the selected vault and carries the account bearer.
    let org_session: CliSyncSession = open_session_for_target(
        &db,
        &identity,
        &server.base,
        "sync-tok",
        Some(Box::new(|service: &str| -> Result<Option<String>> {
            if service == connect::KEYRING_SERVICE_ACCOUNT {
                Ok(Some("acct-tok".to_string()))
            } else {
                Ok(None)
            }
        })),
        &db_path,
        Box::new(|| false),
    )
    .await
    .expect("org session assembles");
    org_session.status().await.expect("org status");
    let seen = server.seen.lock().unwrap().clone();
    let status_reqs: Vec<_> = seen
        .iter()
        .filter(|r| r.path == "/api/v1/sync/status")
        .collect();
    assert!(
        status_reqs
            .last()
            .is_some_and(|r| r.vault.as_deref() == Some("org:org-42")),
        "the org session must be scoped to the selected vault: {seen:?}"
    );
    assert!(
        status_reqs
            .last()
            .is_some_and(|r| r.auth.as_deref() == Some("Bearer acct-tok")),
        "the org vault surface is account-bound: {seen:?}"
    );
}

#[test]
fn http_error_classification_fails_closed_on_stale_credentials() {
    let stale = anyhow::Error::from(persona_core::PersonaError::Io(
        "org api list orgs failed (HTTP 401)".to_string(),
    ));
    assert!(connect::http_error(stale).to_string().contains("HTTP 401"));
    let forbidden = anyhow::Error::from(persona_core::PersonaError::Io(
        "org api get org failed (HTTP 403)".to_string(),
    ));
    assert!(connect::http_error(forbidden)
        .to_string()
        .contains("HTTP 403"));
    let not_found = anyhow::Error::from(persona_core::PersonaError::Io(
        "org api get org failed (HTTP 404)".to_string(),
    ));
    assert!(connect::http_error(not_found)
        .to_string()
        .contains("HTTP 404"));
}
