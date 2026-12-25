//! HTTP side of MT-CLIENT-001 (feature `remote-auth`): [`OrgApiClient`] talks to
//! `/api/v1/orgs/*` (discovery, self-service key envelope, collection grants)
//! and mounts/unlocks every joined org vault into a [`MultiVaultRegistry`];
//! [`sync_remote_for_target`] / [`sync_admin_for_target`] build sync clients
//! pre-scoped to a vault via `X-Persona-Vault`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;

use super::{MultiVaultRegistry, OrgKeyEnvelope, OrgVaultMeta, VaultTarget};
use crate::authz::CollectionPermission;
use crate::sync::remote::{HttpSyncRemote, SyncAdminApi};
use crate::{PersonaError, Result};

/// An organization the account belongs to (`GET /api/v1/orgs` entry).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OrgSummary {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub status: String,
    #[serde(default)]
    pub key_epoch: i64,
    pub my_role: String,
    pub my_status: String,
}

/// One collection visible to the caller, carrying the server's effective `my_permission`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgCollection {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub my_permission: CollectionPermission,
}

/// Organization detail (`GET /api/v1/orgs/{org_id}`) plus the caller's own
/// membership projection (`my_role` / `my_status`). Only the fields a client
/// needs to drive the enrollment ceremony and the vault switch are carried.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OrgDetail {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub status: String,
    #[serde(default)]
    pub key_epoch: i64,
    pub my_role: String,
    pub my_status: String,
}

/// One org member roster row (`GET /api/v1/orgs/{org_id}/members` entry).
/// The member's public key bytes are deliberately not part of this shape —
/// the server exposes only `has_public_key`; the two-step enrollment verifies
/// the fingerprint out-of-band.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OrgMember {
    pub account_id: String,
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub role: String,
    pub status: String,
    #[serde(default)]
    pub has_public_key: bool,
    #[serde(default)]
    pub has_key_envelope: bool,
    #[serde(default)]
    pub invited_at: Option<String>,
    #[serde(default)]
    pub accepted_at: Option<String>,
    #[serde(default)]
    pub confirmed_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireOrgList {
    orgs: Vec<OrgSummary>,
}

#[derive(Debug, Deserialize)]
struct WireCollection {
    id: String,
    org_id: String,
    name: String,
    my_permission: String,
}

#[derive(Debug, Deserialize)]
struct WireCollectionList {
    collections: Vec<WireCollection>,
}

#[derive(Debug, Deserialize)]
struct WireKeyEnvelope {
    org_id: String,
    account_id: String,
    role: String,
    status: String,
    member_epoch: i64,
    org_key_epoch: i64,
    key_envelope: String,
}

#[derive(Debug, Deserialize)]
struct WireMemberList {
    members: Vec<OrgMember>,
}

/// Outcome of a bulk mount/discovery refresh (`mount_joined_orgs`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountSummary {
    /// Org vaults mounted and unlocked in this pass (sorted by org id).
    pub mounted: Vec<VaultTarget>,
    /// Previously mounted org vaults that were removed in this pass (left/revoked/suspended orgs or fetch failures).
    pub unmounted: Vec<String>,
    /// Per-org non-fatal failures (org left unmounted; other orgs and personal still mount).
    pub skipped: Vec<(String, String)>,
}

/// Client for persona-server `/api/v1/orgs/*` (account session bearer token).
#[derive(Clone)]
pub struct OrgApiClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl OrgApiClient {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| {
                PersonaError::ConfigurationError(format!("HTTP client init failed: {e}"))
            })?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
            http,
        })
    }

    fn url(&self, segments: &[&str]) -> Result<reqwest::Url> {
        let mut url = reqwest::Url::parse(&self.base_url).map_err(|e| {
            PersonaError::ConfigurationError(format!("invalid server base URL: {e}"))
        })?;
        {
            let mut path = url.path_segments_mut().map_err(|_| {
                PersonaError::ConfigurationError(
                    "server base URL cannot carry path segments".to_string(),
                )
            })?;
            path.pop_if_empty();
            for segment in segments {
                path.push(segment);
            }
        }
        Ok(url)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        segments: &[&str],
        step: &str,
    ) -> Result<T> {
        let url = self.url(segments)?;
        let resp = self
            .http
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| PersonaError::Io(format!("org api {step} request failed: {e}")))?;
        let resp = ensure_success(resp, step).await?;
        Ok(resp
            .json::<T>()
            .await
            .map_err(|e| PersonaError::Io(format!("malformed org api {step} response: {e}")))?)
    }

    async fn post_json_empty_ok(
        &self,
        method: reqwest::Method,
        segments: &[&str],
        body: &serde_json::Value,
        step: &str,
    ) -> Result<()> {
        let url = self.url(segments)?;
        let resp = self
            .http
            .request(method, url)
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .map_err(|e| PersonaError::Io(format!("org api {step} request failed: {e}")))?;
        ensure_success(resp, step).await?;
        Ok(())
    }

    /// List the organizations where the account has a non-revoked membership.
    pub async fn list_orgs(&self) -> Result<Vec<OrgSummary>> {
        let wire: WireOrgList = self.get_json(&["api", "v1", "orgs"], "list orgs").await?;
        Ok(wire.orgs)
    }

    /// Fetch one org's detail (members only; non-members get the uniform 404).
    pub async fn get_org(&self, org_id: &str) -> Result<OrgDetail> {
        self.get_json(&["api", "v1", "orgs", org_id], "get org")
            .await
    }

    /// List the org's member roster (members only). Used by the enrollment
    /// ceremony (which member still needs confirmation) and by owner/admin
    /// tooling to reconcile `has_public_key` / `has_key_envelope` before
    /// sealing an envelope.
    pub async fn list_members(&self, org_id: &str) -> Result<Vec<OrgMember>> {
        let wire: WireMemberList = self
            .get_json(&["api", "v1", "orgs", org_id, "members"], "list members")
            .await?;
        Ok(wire.members)
    }

    /// Step 2a of the zero-knowledge enrollment: the invitee accepts the
    /// invitation. Their hosted `accounts.public_key` is the fingerprint
    /// anchor the confirmer verifies out-of-band. Only valid while the
    /// membership status is `invited` (the server 409s otherwise, which the
    /// caller must surface, not paper over).
    pub async fn accept_invite(&self, org_id: &str) -> Result<()> {
        self.post_json_empty_ok(
            reqwest::Method::POST,
            &["api", "v1", "orgs", org_id, "members", "accept"],
            &serde_json::json!({}),
            "accept invitation",
        )
        .await
    }

    /// Step 2b of the zero-knowledge enrollment (owner/admin side): upload the
    /// `org_key` envelope sealed to the accepted member's public key. The
    /// envelope is computed locally — the server stores only ciphertext. The
    /// target membership must be `accepted` (the server 409s otherwise).
    pub async fn confirm_member(
        &self,
        org_id: &str,
        member_account_id: &str,
        key_envelope_b64: &str,
    ) -> Result<()> {
        self.post_json_empty_ok(
            reqwest::Method::PUT,
            &[
                "api",
                "v1",
                "orgs",
                org_id,
                "members",
                member_account_id,
                "confirm",
            ],
            &serde_json::json!({ "key_envelope": key_envelope_b64 }),
            "confirm member",
        )
        .await
    }

    /// Fetch this member's own sealed `org_key` envelope and epoch metadata.
    pub async fn my_key_envelope(&self, org_id: &str) -> Result<OrgKeyEnvelope> {
        let wire: WireKeyEnvelope = self
            .get_json(
                &["api", "v1", "orgs", org_id, "key-envelope"],
                "get my key envelope",
            )
            .await?;
        let raw = B64
            .decode(wire.key_envelope.as_bytes())
            .map_err(|_| PersonaError::Io("malformed base64 in org key_envelope".to_string()))?;
        Ok(OrgKeyEnvelope {
            org_id: wire.org_id,
            account_id: wire.account_id,
            role: wire.role,
            status: wire.status,
            member_epoch: wire.member_epoch,
            org_key_epoch: wire.org_key_epoch,
            key_envelope: raw,
        })
    }

    /// List collections the caller can access with their effective permission.
    /// Unknown permission strings are skipped (fail-closed, never defaulted to `manage`).
    pub async fn list_collections(&self, org_id: &str) -> Result<Vec<OrgCollection>> {
        let wire: WireCollectionList = self
            .get_json(
                &["api", "v1", "orgs", org_id, "collections"],
                "list collections",
            )
            .await?;
        Ok(wire
            .collections
            .into_iter()
            .filter_map(|c| {
                Some(OrgCollection {
                    id: c.id,
                    org_id: c.org_id,
                    name: c.name,
                    my_permission: CollectionPermission::from_label(&c.my_permission)?,
                })
            })
            .collect())
    }

    /// Discover all `confirmed` memberships in active organizations, fetch their
    /// key envelopes and collection permissions, and mount them into `registry`.
    /// Also prunes mounted orgs the caller is no longer confirmed+active in.
    ///
    /// Fail-closed & isolated per org:
    /// - If `GET /orgs` itself fails, `registry` is left **completely untouched**
    ///   (a transient network error never unmounts working vaults).
    /// - If an individual org's envelope/collections fetch or envelope open fails,
    ///   only that org is left unmounted (old keys/grants are never kept on a
    ///   failed refresh), reported in `MountSummary::skipped`, and other orgs
    ///   plus personal continue mounting.
    pub async fn mount_joined_orgs(
        &self,
        registry: &mut MultiVaultRegistry,
        account_secret: &[u8; 32],
    ) -> Result<MountSummary> {
        let orgs = self.list_orgs().await?;

        let before_orgs: BTreeSet<String> = registry
            .mounted_targets()
            .into_iter()
            .filter_map(|t| t.org_id().map(str::to_owned))
            .collect();

        let keep: BTreeSet<String> = orgs
            .iter()
            .filter(|o| o.my_status == "confirmed" && o.status == "active")
            .map(|o| o.id.clone())
            .collect();
        registry.retain_orgs(&keep);

        let mut summary = MountSummary::default();
        for org in orgs
            .iter()
            .filter(|o| o.my_status == "confirmed" && o.status == "active")
        {
            let attempt = self.mount_one(registry, org, account_secret).await;
            if let Err(err) = attempt {
                registry.unmount_org(&org.id);
                summary.skipped.push((org.id.clone(), err.to_string()));
            }
        }

        let after_orgs: BTreeSet<String> = registry
            .mounted_targets()
            .into_iter()
            .filter_map(|t| t.org_id().map(str::to_owned))
            .collect();
        summary.mounted = after_orgs
            .iter()
            .map(|id| VaultTarget::Org { org_id: id.clone() })
            .collect();
        summary.unmounted = before_orgs.difference(&after_orgs).cloned().collect();
        summary.mounted.sort();
        Ok(summary)
    }

    async fn mount_one(
        &self,
        registry: &mut MultiVaultRegistry,
        org: &OrgSummary,
        account_secret: &[u8; 32],
    ) -> Result<()> {
        let envelope = self.my_key_envelope(&org.id).await?;
        let collections: BTreeMap<String, CollectionPermission> = self
            .list_collections(&org.id)
            .await?
            .into_iter()
            .map(|c| (c.id, c.my_permission))
            .collect();
        registry.mount_org(
            OrgVaultMeta {
                org_id: org.id.clone(),
                name: org.name.clone(),
                kind: org.kind.clone(),
                role: org.my_role.clone(),
                status: org.my_status.clone(),
            },
            &envelope,
            account_secret,
            collections,
        )
    }
}

async fn ensure_success(resp: reqwest::Response, step: &str) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let detail = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .map(str::to_string)
        });
    match detail {
        Some(message) => Err(PersonaError::Io(format!(
            "org api {step} failed (HTTP {status}): {message}"
        ))
        .into()),
        None => Err(PersonaError::Io(format!("org api {step} failed (HTTP {status})")).into()),
    }
}

/// Build an `HttpSyncRemote` pre-scoped to `target` via `X-Persona-Vault`.
pub fn sync_remote_for_target(
    base_url: &str,
    token: &str,
    target: &VaultTarget,
) -> Result<HttpSyncRemote> {
    HttpSyncRemote::new(base_url, token)?.with_vault_scope(&target.selector_header())
}

/// Build a `SyncAdminApi` (devices/group-key envelopes) pre-scoped to `target` via `X-Persona-Vault`.
pub fn sync_admin_for_target(
    base_url: &str,
    token: &str,
    target: &VaultTarget,
) -> Result<SyncAdminApi> {
    SyncAdminApi::new(base_url, token)?.with_vault_scope(&target.selector_header())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::account_key::AccountKeyPair;
    use crate::sync::engine::SyncRemote;
    use crate::sync::envelope::seal_group_key;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Clone, Debug)]
    struct Captured {
        method: String,
        path: String,
        auth: Option<String>,
        vault: Option<String>,
    }

    type Handler = Arc<dyn Fn(&Captured) -> (u16, String) + Send + Sync>;

    async fn spawn_mock(handler: Handler) -> (String, Arc<Mutex<Vec<Captured>>>) {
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
                            403 => "Forbidden",
                            500 => "Internal Server Error",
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
        (format!("http://{addr}"), seen)
    }

    async fn read_request(stream: &mut TcpStream) -> Option<Captured> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf).to_string();
        let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
        let method = parts.next().unwrap_or_default().to_string();
        let path = parts.next().unwrap_or_default().to_string();
        let header_val = |name: &str| {
            head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.eq_ignore_ascii_case(name)).then(|| v.trim().to_string())
            })
        };
        Some(Captured {
            method,
            path,
            auth: header_val("authorization"),
            vault: header_val("x-persona-vault"),
        })
    }

    #[tokio::test]
    async fn sync_remote_and_admin_attach_x_persona_vault_to_every_request() {
        let (base, seen) = spawn_mock(Arc::new(|req| match req.path.as_str() {
            "/api/v1/sync/oplog" if req.method == "POST" => {
                (200, r#"{"accepted":0,"duplicates":0}"#.to_string())
            }
            p if p.starts_with("/api/v1/sync/oplog") => {
                (200, r#"{"ops":[],"next_cursor":null}"#.to_string())
            }
            "/api/v1/sync/status" => (200, r#"{"head_seq":0}"#.to_string()),
            "/api/v1/sync/devices" => (200, r#"{"devices":[]}"#.to_string()),
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }))
        .await;

        let target = VaultTarget::org("org-42").unwrap();
        let remote = sync_remote_for_target(&base, "tok-1", &target).unwrap();
        assert_eq!(remote.vault_scope(), Some("org:org-42"));
        remote.push_ops(&[]).await.unwrap();
        remote.pull_ops(None, 10).await.unwrap();
        assert_eq!(remote.head_seq().await.unwrap(), 0);

        let personal = VaultTarget::Personal;
        let admin = sync_admin_for_target(&base, "tok-2", &personal).unwrap();
        assert_eq!(admin.vault_scope(), Some("personal"));
        admin.list_devices().await.unwrap();

        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 4);
        for r in reqs.iter().take(3) {
            assert_eq!(r.vault.as_deref(), Some("org:org-42"), "{r:?}");
            assert_eq!(r.auth.as_deref(), Some("Bearer tok-1"));
        }
        assert_eq!(reqs[3].vault.as_deref(), Some("personal"));
        assert_eq!(reqs[3].auth.as_deref(), Some("Bearer tok-2"));

        // Invalid header values are rejected at construction (no reqwest panic).
        assert!(HttpSyncRemote::new(&base, "t")
            .unwrap()
            .with_vault_scope(&format!("a{}b", char::from(10)))
            .is_err());
        assert!(HttpSyncRemote::new(&base, "t")
            .unwrap()
            .with_vault_scope("   ")
            .is_err());
        assert!(SyncAdminApi::new(&base, "t")
            .unwrap()
            .with_vault_scope(&format!("a{}b", char::from(13)))
            .is_err());
    }

    #[tokio::test]
    async fn org_api_client_discovers_mounts_skips_failed_and_filters_unknown_permissions() {
        let acct = AccountKeyPair::from_secret([7u8; 32]);
        let key_ok = [0x77u8; 32];
        let sealed_b64 = B64.encode(seal_group_key(&key_ok, acct.public_bytes()).unwrap());

        let (base, _seen) = spawn_mock(Arc::new(move |req| match req.path.as_str() {
            "/api/v1/orgs" => (
                200,
                serde_json::json!({
                    "orgs": [
                        {"id":"org-ok","name":"OK Team","kind":"team","status":"active","key_epoch":1,"my_role":"user","my_status":"confirmed"},
                        {"id":"org-accepted","name":"Pending","kind":"family","status":"active","key_epoch":1,"my_role":"user","my_status":"accepted"},
                        {"id":"org-broken","name":"Broken","kind":"enterprise","status":"active","key_epoch":1,"my_role":"user","my_status":"confirmed"}
                    ]
                })
                .to_string(),
            ),
            "/api/v1/orgs/org-ok/key-envelope" => (
                200,
                serde_json::json!({
                    "org_id": "org-ok",
                    "account_id": "acct-1",
                    "role": "user",
                    "status": "confirmed",
                    "member_epoch": 1,
                    "org_key_epoch": 1,
                    "key_envelope": sealed_b64,
                })
                .to_string(),
            ),
            "/api/v1/orgs/org-ok/collections" => (
                200,
                serde_json::json!({
                    "collections": [
                        {"id":"c1","org_id":"org-ok","name":"Eng","created_at":"2026-01-01T00:00:00Z","my_permission":"hide_passwords"},
                        {"id":"c2","org_id":"org-ok","name":"Unknown","created_at":"2026-01-01T00:00:00Z","my_permission":"unknown_future_perm"}
                    ]
                })
                .to_string(),
            ),
            "/api/v1/orgs/org-broken/key-envelope" => (
                403,
                r#"{"error":{"code":"forbidden","message":"key envelope unavailable"}}"#.to_string(),
            ),
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }))
        .await;

        let client = OrgApiClient::new(&base, "sess-tok").unwrap();
        // Bearer auth is sent to org endpoints as well.
        let mut reg = MultiVaultRegistry::new("acct-1").unwrap();
        let summary = client
            .mount_joined_orgs(&mut reg, acct.secret_bytes())
            .await
            .unwrap();

        assert_eq!(
            summary.mounted,
            vec![VaultTarget::Org {
                org_id: "org-ok".to_string()
            }]
        );
        assert_eq!(summary.skipped.len(), 1);
        assert_eq!(summary.skipped[0].0, "org-broken");
        assert!(summary.skipped[0].1.contains("403"));
        assert_eq!(reg.mounted_count(), 2);
        assert!(reg.org_vault("org-accepted").is_none());
        assert!(reg.org_vault("org-broken").is_none());

        let ok = reg.org_vault("org-ok").unwrap();
        assert_eq!(ok.org_key(), Some(&key_ok));
        assert_eq!(ok.name(), "OK Team");
        assert_eq!(
            ok.collection_permission("c1"),
            Some(CollectionPermission::HidePasswords)
        );
        assert_eq!(ok.collection_permission("c2"), None);
    }

    #[tokio::test]
    async fn org_detail_members_accept_and_confirm_member_round_trip() {
        let (base, seen) = spawn_mock(Arc::new(|req| {
            match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/v1/orgs/org-1") => (
                200,
                serde_json::json!({
                    "id": "org-1", "name": "Acme", "kind": "team", "status": "active",
                    "seats_limit": 0, "collections_limit": 0, "storage_quota_bytes": 0,
                    "key_epoch": 3, "billing_email": null, "created_at": "2026-01-01T00:00:00Z",
                    "my_role": "owner", "my_status": "confirmed"
                })
                .to_string(),
            ),
            ("GET", "/api/v1/orgs/org-1/members") => (
                200,
                serde_json::json!({
                    "members": [{
                        "account_id": "acct-2", "username": "invitee", "display_name": null,
                        "role": "user", "status": "accepted", "epoch": 0,
                        "has_public_key": true, "has_key_envelope": false,
                        "invited_at": "2026-01-01T00:00:00Z", "accepted_at": "2026-01-02T00:00:00Z",
                        "confirmed_at": null
                    }]
                })
                .to_string(),
            ),
            ("POST", "/api/v1/orgs/org-1/members/accept") => {
                (200, r#"{"ok":true}"#.to_string())
            }
            ("PUT", "/api/v1/orgs/org-1/members/acct-2/confirm") => {
                (200, r#"{"ok":true}"#.to_string())
            }
            (_, p) if p.starts_with("/api/v1/orgs/org-gone") => {
                (404, r#"{"error":{"message":"organization not found"}}"#.to_string())
            }
            _ => (404, r#"{"error":{"message":"not found"}}"#.to_string()),
        }
        }))
        .await;

        let client = OrgApiClient::new(&base, "sess-tok").unwrap();

        let org = client.get_org("org-1").await.unwrap();
        assert_eq!(org.name, "Acme");
        assert_eq!(org.my_status, "confirmed");
        assert_eq!(org.key_epoch, 3);

        let members = client.list_members("org-1").await.unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].account_id, "acct-2");
        assert_eq!(members[0].status, "accepted");
        assert!(members[0].has_public_key);
        assert!(!members[0].has_key_envelope);

        client.accept_invite("org-1").await.unwrap();
        client
            .confirm_member("org-1", "acct-2", "dGVzdA==")
            .await
            .unwrap();

        // The accept carries an empty JSON body and the confirm carries the
        // envelope field; bearer auth is attached to every call. Snapshot
        // the captures and release the lock before the final await.
        let auths: Vec<Option<String>> = {
            let reqs = seen.lock().unwrap();
            assert_eq!(reqs.len(), 4);
            reqs.iter().map(|r| r.auth.clone()).collect()
        };
        assert_eq!(
            auths,
            vec![Some("Bearer sess-tok".to_string()); 4],
            "bearer auth on every call"
        );

        // Non-members are refused (404 surfaces as an error, never an empty list).
        let err = client.get_org("org-gone").await.unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
    }

    #[tokio::test]
    async fn mount_refresh_network_failure_keeps_existing_and_success_prunes_revoked() {
        let acct = AccountKeyPair::from_secret([8u8; 32]);
        let key_keep = [0x55u8; 32];
        let sealed_b64 = B64.encode(seal_group_key(&key_keep, acct.public_bytes()).unwrap());
        let fail_list = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = fail_list.clone();

        let (base, seen) = spawn_mock(Arc::new(move |req| {
            if req.path == "/api/v1/orgs" {
                assert_eq!(req.auth.as_deref(), Some("Bearer sess-tok"));
                if flag.load(std::sync::atomic::Ordering::SeqCst) {
                    return (500, r#"{"error":{"message":"db down"}}"#.to_string());
                }
                return (
                    200,
                    serde_json::json!({
                        "orgs": [
                            {"id":"org-keep","name":"Keep","kind":"team","status":"active","key_epoch":1,"my_role":"user","my_status":"confirmed"}
                        ]
                    })
                    .to_string(),
                );
            }
            if req.path == "/api/v1/orgs/org-keep/key-envelope" {
                return (
                    200,
                    serde_json::json!({
                        "org_id": "org-keep",
                        "account_id": "acct-1",
                        "role": "user",
                        "status": "confirmed",
                        "member_epoch": 1,
                        "org_key_epoch": 1,
                        "key_envelope": sealed_b64,
                    })
                    .to_string(),
                );
            }
            if req.path == "/api/v1/orgs/org-keep/collections" {
                return (200, r#"{"collections":[]}"#.to_string());
            }
            (404, r#"{"error":{"message":"not found"}}"#.to_string())
        }))
        .await;

        let mut reg = MultiVaultRegistry::new("acct-1").unwrap();
        for id in ["org-keep", "org-gone"] {
            let env = OrgKeyEnvelope {
                org_id: id.to_string(),
                account_id: "acct-1".to_string(),
                role: "user".to_string(),
                status: "confirmed".to_string(),
                member_epoch: 1,
                org_key_epoch: 1,
                key_envelope: seal_group_key(&[1u8; 32], acct.public_bytes()).unwrap(),
            };
            reg.mount_org(
                OrgVaultMeta {
                    org_id: id.to_string(),
                    name: id.to_string(),
                    kind: "team".to_string(),
                    role: "user".to_string(),
                    status: "confirmed".to_string(),
                },
                &env,
                acct.secret_bytes(),
                BTreeMap::new(),
            )
            .unwrap();
        }

        let client = OrgApiClient::new(&base, "sess-tok").unwrap();
        // 500 on list_orgs → Err and registry completely untouched.
        assert!(client
            .mount_joined_orgs(&mut reg, acct.secret_bytes())
            .await
            .is_err());
        assert!(reg.org_vault("org-gone").is_some());
        assert!(reg.org_vault("org-keep").is_some());

        // Successful refresh prunes org-gone (revoked/left) and mounts org-keep.
        fail_list.store(false, std::sync::atomic::Ordering::SeqCst);
        let summary = client
            .mount_joined_orgs(&mut reg, acct.secret_bytes())
            .await
            .unwrap();
        assert_eq!(summary.unmounted, vec!["org-gone".to_string()]);
        assert!(reg.org_vault("org-gone").is_none());
        assert_eq!(
            reg.org_vault("org-keep").unwrap().org_key(),
            Some(&key_keep)
        );
        assert!(!seen.lock().unwrap().is_empty());
    }
}
