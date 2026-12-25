//! /api authentication: a set of named-device Bearer tokens + SRP short-term tokens,
//! fail-closed.
//!
//! `PERSONA_SERVER_TOKENS="laptop:tok1,phone:tok2"` configures multi-device tokens;
//! the legacy `PERSONA_SERVER_TOKEN` is still accepted (as the "default" device). With no
//! token configured at all, all of /api is 503 (disabled takes precedence over
//! authentication failure, exposing no probeable difference); when configured,
//! `require_bearer` tries the static tokens then the SRP short-term tokens in turn (the
//! latter issued by the `/api/v1/auth/*` handshake, E2EE sync track phase 1), performing an
//! early-exit-free constant-time comparison against the static entries. The device name is
//! derived from the winning token and cannot be self-reported by the client; on a hit it is
//! passed to handlers via request extensions ([`DeviceName`]). `/`, `/health` and
//! `/metrics` are authentication-free.
//!
//! SRP session/token/lockout state ([`SrpAuthState`]) is entirely in memory and
//! deliberately not persisted.

#[cfg(feature = "full")]
use std::collections::HashMap;

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
#[cfg(feature = "full")]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[cfg(feature = "full")]
use base64::Engine as _;
use subtle::ConstantTimeEq;

use crate::api::ApiError;
use crate::state::AppState;

/// Request header carrying a DR-11 org machine API key (MT-RT-001f):
/// `X-Org-Api-Key: <client_id>:<client_secret>`.
pub const ORG_API_KEY_HEADER: &str = "x-org-api-key";

/// A single named-device token.
struct DeviceToken {
    device_name: String,
    token: String,
}

/// A set of named-device tokens (the parse result of `PERSONA_SERVER_TOKENS`).
///
/// Until device names land in the devices table in phase 2, they are derived from token
/// ownership; the wire protocol is unchanged.
pub struct AuthTokens {
    entries: Vec<DeviceToken>,
}

impl AuthTokens {
    /// The legacy single-token view: acts as the "default" device. An empty string is
    /// equivalent to unconfigured (empty set, API disabled — keeping the filtering
    /// semantics of "configured but wrongly, to an empty value").
    pub fn single(token: &str) -> Self {
        if token.is_empty() {
            return Self {
                entries: Vec::new(),
            };
        }
        Self {
            entries: vec![DeviceToken {
                device_name: "default".to_owned(),
                token: token.to_owned(),
            }],
        }
    }

    /// Parses `name:token,name:token`.
    ///
    /// Fail-closed: names are non-empty, at most 64 bytes (UTF-8), and contain no
    /// `:`/`,`/whitespace; tokens are non-empty; device names must not repeat (ambiguous
    /// ownership); any invalid entry returns Err (main errors out at startup — a
    /// "configured but wrongly" state must not be allowed to become half-usable). An empty
    /// spec yields an empty set (equivalent to unconfigured).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut entries = Vec::new();
        for raw in spec.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((name, token)) = entry.split_once(':') else {
                return Err(format!("条目 {entry:?} 缺少 name:token 分隔符"));
            };
            let name = name.trim();
            let token = token.trim();
            if name.is_empty()
                || name.len() > 64
                || name.contains(|c: char| c.is_whitespace())
                || token.is_empty()
                || token.contains(|c: char| c.is_whitespace())
            {
                return Err(format!(
                    "条目 {entry:?} 非法：设备名须非空且 ≤64 字节且不含空白，令牌须非空且不含空白"
                ));
            }
            if name.contains(',') || token.contains(',') {
                // Leftovers already truncated by split(',') are explicitly rejected here
                // (e.g. "a:b,c" is one whole entry)
                return Err(format!("条目 {entry:?} 含非法字符 ','"));
            }
            if entries
                .iter()
                .any(|entry: &DeviceToken| entry.device_name == name)
            {
                return Err(format!("设备名 {name:?} 重复"));
            }
            entries.push(DeviceToken {
                device_name: name.to_owned(),
                token: token.to_owned(),
            });
        }
        Ok(Self { entries })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of configured device tokens (count only; never exposes values).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Runs an early-exit-free constant-time comparison over every entry and returns the
    /// winning entry's device name.
    ///
    /// The loop always runs to completion whether or not a hit has occurred (a constant
    /// number of comparisons), avoiding leaking by position which entry was correct.
    pub fn authenticate(&self, provided: &[u8]) -> Option<&str> {
        let mut matched: Option<&str> = None;
        for entry in &self.entries {
            let equal = constant_time_eq(provided, entry.token.as_bytes());
            if equal && matched.is_none() {
                matched = Some(&entry.device_name);
            }
        }
        matched
    }
}

/// The device name injected by the authentication middleware (derived from the winning
/// token; the client cannot self-report it). Backup endpoints attribute versions by this;
/// a missing extension means the auth layer was bypassed, and extraction fails with 500.
#[derive(Clone, Debug)]
pub struct DeviceName(pub String);

/// Marker extension injected by [`require_admin_bearer`] (ADMIN-001): the
/// request authenticated on one of the admin rails. Handlers extract it to
/// prove the middleware ran (a missing extension = bypass = 500).
#[derive(Clone, Debug)]
pub struct AdminIdentity;

/// Credential context of the authenticated admin request (injected by
/// [`require_admin_bearer`] alongside [`AdminIdentity`]). Drives the dual-rail
/// high-risk step-up policy in [`check_admin_reauth`] and records the real
/// actor in the admin audit trail.
#[derive(Clone, Debug)]
pub struct AdminSessionAuth {
    /// Audit actor: `"admin"` for the emergency token rail, otherwise the
    /// Super-Admin's `account_id`.
    pub actor: String,
    /// `"token"` (`PERSONA_ADMIN_TOKEN`), `"passkey"` / `"srp"` (account session
    /// `auth_method`), or `"oidc"` (Persona OIDC provider access token).
    pub rail: String,
    /// The presented Bearer secret (re-presented in `X-Admin-Reauth` on SSO rails).
    pub token: String,
    /// Session issuance time (`account_sessions.created_at`); `None` when the
    /// underlying credential carries no issuance timestamp.
    pub created_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Maximum age of a Passkey-authenticated session for high-risk step-up on
/// the OIDC/Passkey Super-Admin rail (5 minutes).
#[cfg(feature = "full")]
pub const ADMIN_STEP_UP_MAX_AGE_SECS: i64 = 300;

/// The account id injected by [`require_org_bearer`] (ORG-002): organization
/// management is account-keyed, so the caller's account is derived from the
/// winning token — never self-reported. A missing extension means the auth
/// layer was bypassed, and extraction fails with 500.
#[derive(Clone, Debug)]
pub struct AccountId(pub String);

/// The machine principal of a DR-11 org API key request (MT-RT-001f), injected
/// by [`require_org_machine_bearer`]. Distinct from [`AccountId`] on purpose:
/// an `X-Org-Api-Key` identifies an *automation credential of an org*, not a
/// human account. Handlers use it to resolve their audit actor and to enforce
/// the key's scope allow-list on the called endpoint.
///
/// `account_id` is `None` for a machine call — the identity has no account, so
/// an account-scoped operation must refuse. A missing extension means the auth
/// layer was bypassed, and extraction fails with 500.
#[derive(Clone, Debug)]
pub struct MachineAuth {
    /// The org the key belongs to (the org it may touch).
    pub org_id: String,
    /// The key's row id (`org_api_keys.id`); `last_used_at` is stamped per call.
    pub key_id: String,
    /// The public credential id (`org_api_keys.client_id` — not a secret).
    pub client_id: String,
    /// The frozen scope allow-list (`members.read`, `collections.write`, ...).
    pub scopes: Vec<String>,
    /// `Some(account_id)` when the request authenticated on a human account rail
    /// (a Bearer session token), `None` when it authenticated on the machine rail.
    pub account_id: Option<String>,
}

impl MachineAuth {
    /// Whether the key's allow-list covers `scope`.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// Optional request header selecting the sync/backups vault bucket (`X-Persona-Vault`).
/// Values: absent or `"personal"` = the caller's default personal/legacy vault;
/// `"org:<org_id>"` = an organization vault (only for account-bound tokens, and only
/// after server-side `confirmed` membership + active org checks — never a bare
/// self-reported cross-tenant claim).
pub const VAULT_SCOPE_HEADER: &str = "x-persona-vault";

/// The vault a sync/backups request operates in (MT-002, MULTI_TENANT_ORG_DESIGN DR-1).
///
/// The default scope is **derived from the authenticated identity, never self-reported**:
/// - static tokens (`PERSONA_SERVER_TOKENS`) → the legacy bucket
///   (`personal`, `""`), the pre-multi-tenant single-tenant path;
/// - SRP short-term device tokens → the owning account's personal vault when the
///   device is enrolled+authorized in `account_devices`, otherwise the legacy bucket;
/// - account session tokens (`account_sessions`) → that account's personal vault.
///
/// A caller may explicitly select an org vault with `X-Persona-Vault: org:<org_id>`;
/// `require_sync_bearer` verifies that the winning identity belongs to a confirmed
/// account-bound `org_members` row of an `active` organization before switching
/// `vault_type` to `"org"`.
///
/// `vault_id == ""` is the unattributed legacy bucket: it never matches a real
/// account_id / org_id (UUID), so legacy data stays invisible to account-scoped
/// access and vice versa (DR-1: 未归属数据不得通过多租户接口读取).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultScope {
    pub vault_type: String,
    pub vault_id: String,
}

impl VaultScope {
    /// The legacy single-tenant bucket (`personal`, `""`).
    pub fn legacy() -> Self {
        Self {
            vault_type: "personal".to_owned(),
            vault_id: String::new(),
        }
    }

    /// An account's personal vault (`personal`, account_id).
    pub fn personal(account_id: String) -> Self {
        Self {
            vault_type: "personal".to_owned(),
            vault_id: account_id,
        }
    }
}

/// The in-memory state for SRP sessions/tokens/lockouts (E2EE sync track phase 1).
///
/// Everything is **deliberately not persisted**: a server restart = pending handshakes
/// are lost (clients re-run challenge) and short-term tokens become invalid (clients log
/// in again) — authentication sessions are not data, and persisting them would only widen
/// the attack surface. It shares `AuthTokens`' lifecycle: it exists only when static
/// tokens are configured (fail-closed alignment — TOKENS unset = the auth system is not
/// enabled at all).
#[cfg(feature = "full")]
pub struct SrpAuthState {
    /// Pending challenges: session_id -> (device name, b_priv, a_pub, filter moment).
    /// b_priv is as sensitive as the verifier; it stays in memory only and is dropped when
    /// its TTL expires.
    challenges: std::sync::Mutex<HashMap<String, SrpChallengeEntry>>,
    /// Issued short-term tokens: token -> (device name, expiry moment).
    tokens: std::sync::RwLock<HashMap<String, SrpTokenEntry>>,
    /// Failure counts (lockout): device name -> (consecutive failures, lockout deadline).
    failures: std::sync::Mutex<HashMap<String, SrpFailureEntry>>,
}

#[cfg(feature = "full")]
pub(crate) struct SrpChallengeEntry {
    pub(crate) device_name: String,
    pub(crate) verifier: Vec<u8>,
    pub(crate) b_priv: Vec<u8>,
    pub(crate) client_public: Vec<u8>,
    pub(crate) expires_at: std::time::Instant,
}

#[cfg(feature = "full")]
impl SrpAuthState {
    pub fn new() -> Self {
        Self {
            challenges: std::sync::Mutex::new(HashMap::new()),
            tokens: std::sync::RwLock::new(HashMap::new()),
            failures: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn store_challenge(&self, id: String, entry: SrpChallengeEntry) {
        self.challenges
            .lock()
            .expect("challenge lock")
            .insert(id, entry);
    }

    /// Take an unexpired challenge (removed from the cache upon verification — one entry
    /// per handshake).
    pub(crate) fn take_challenge(&self, id: &str) -> Option<SrpChallengeEntry> {
        let mut map = self.challenges.lock().expect("challenge lock");
        Self::prune_challenges(&mut map);
        map.remove(id)
            .filter(|e| e.expires_at > std::time::Instant::now())
    }

    /// Lazy cleanup: every touch of the cache also drops expired entries (no timer task).
    fn prune_challenges(map: &mut HashMap<String, SrpChallengeEntry>) {
        let now = std::time::Instant::now();
        map.retain(|_, e| e.expires_at > now);
    }

    /// Issue a short-term Bearer token (random, at least 256-bit, base64url).
    pub(crate) fn issue_token(&self, device_name: &str) -> String {
        let raw: [u8; 32] = rand::random();
        let token = URL_SAFE_NO_PAD.encode(raw);
        self.tokens.write().expect("token lock").insert(
            token.clone(),
            SrpTokenEntry {
                device_name: device_name.to_owned(),
                expires_at: std::time::Instant::now() + SRP_TOKEN_TTL,
            },
        );
        token
    }

    /// Verify a short-term token and return the device name on a hit; expired entries are
    /// pruned along the way.
    pub fn authenticate_token(&self, token: &str) -> Option<String> {
        let mut map = self.tokens.write().expect("token lock");
        let now = std::time::Instant::now();
        map.retain(|_, e| e.expires_at > now);
        map.get(token).map(|e| e.device_name.clone())
    }

    /// Revoke every unexpired short-term token of a device and discard its pending
    /// handshakes (device-lifecycle closure: invoked in cascade when a sync device is
    /// revoked — existing tokens become invalid **immediately** rather than waiting for
    /// the TTL to run out). Returns the number of token entries removed.
    pub fn revoke_device(&self, device_name: &str) -> usize {
        let mut tokens = self.tokens.write().expect("token lock");
        let before = tokens.len();
        tokens.retain(|_, e| e.device_name != device_name);
        let removed = before - tokens.len();
        drop(tokens);
        self.challenges
            .lock()
            .expect("challenge lock")
            .retain(|_, e| e.device_name != device_name);
        removed
    }

    /// Login failure accounting.
    pub(crate) fn register_failure(&self, device_name: &str) {
        let mut map = self.failures.lock().expect("failure lock");
        let entry = map
            .entry(device_name.to_owned())
            .or_insert(SrpFailureEntry {
                count: 0,
                locked_until: None,
            });
        if let Some(until) = entry.locked_until {
            if until > std::time::Instant::now() {
                return; // already locked: no accumulation within the window (resetting is
                        // pointless)
            }
        }
        entry.count += 1;
        if entry.count >= SRP_MAX_FAILURES {
            entry.locked_until = Some(std::time::Instant::now() + SRP_LOCKOUT);
            entry.count = 0;
        }
    }

    /// Login success: clear the failure count.
    pub(crate) fn clear_failures(&self, device_name: &str) {
        self.failures
            .lock()
            .expect("failure lock")
            .remove(device_name);
    }

    /// Whether currently locked (pre-checked at the verify entry point; no side effects).
    pub(crate) fn is_locked(&self, device_name: &str) -> bool {
        self.failures
            .lock()
            .expect("failure lock")
            .get(device_name)
            .and_then(|e| e.locked_until)
            .is_some_and(|until| until > std::time::Instant::now())
    }
}

/// Challenge cache lifetime: the client completes verify within the window; past it, the
/// client re-runs challenge.
#[cfg(feature = "full")]
pub(crate) const SRP_CHALLENGE_TTL: std::time::Duration = std::time::Duration::from_secs(120);

/// Short-term token TTL: 15 minutes. Past it, the client logs in again via SRP (matching
/// the design doc's "on the order of minutes").
#[cfg(feature = "full")]
pub(crate) const SRP_TOKEN_TTL: std::time::Duration = std::time::Duration::from_secs(900);

/// Lockout threshold: 5 consecutive failures (matching the local user_auth's semantics
/// of 5).
#[cfg(feature = "full")]
pub(crate) const SRP_MAX_FAILURES: u32 = 5;

/// Lockout duration.
#[cfg(feature = "full")]
pub(crate) const SRP_LOCKOUT: std::time::Duration = std::time::Duration::from_secs(900);

#[cfg(feature = "full")]
impl Default for SrpAuthState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "full")]
struct SrpTokenEntry {
    device_name: String,
    expires_at: std::time::Instant,
}

#[cfg(feature = "full")]
struct SrpFailureEntry {
    count: u32,
    locked_until: Option<std::time::Instant>,
}

pub async fn require_bearer(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(tokens) = state.auth.as_deref() else {
        return ApiError::disabled().into_response();
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    // Static tokens first (early-exit-free constant-time comparison); on a miss, consult
    // the short-term token table if SRP is configured (hash-table lookup — the tokens are
    // random values of at least 256 bits, so there is no dictionary to mount).
    let device =
        provided.and_then(|token| tokens.authenticate(token.as_bytes()).map(str::to_owned));
    #[cfg(feature = "full")]
    let device = device.or_else(|| state.srp.as_ref()?.authenticate_token(provided?));
    let Some(device) = device else {
        return ApiError::unauthorized().into_response();
    };
    let mut req = req;
    req.extensions_mut().insert(DeviceName(device));
    next.run(req).await
}

/// Relay companion to [`require_bearer`]: every relay request operates in the legacy
/// bucket — the relay schema has no account tables by construction
/// (`run_relay_migrations`), so no richer scope can be resolved.
pub async fn legacy_vault_scope(req: Request, next: Next) -> Response {
    let mut req = req;
    req.extensions_mut().insert(VaultScope::legacy());
    next.run(req).await
}

/// The Bearer middleware for the sync/backups surfaces (MT-002): like
/// [`require_bearer`] it accepts static and SRP short-term tokens, and additionally
/// unexpired account session tokens (`account_sessions`). Beyond authentication it
/// resolves the request's [`VaultScope`] from the identity (see the type's docs) and
/// injects both extensions. Sync paths carry no account path segment — the identity
/// itself is the scope, so no path-ownership comparison applies (unlike
/// [`require_account_bearer`], which guards the `/accounts/{id}/*` shape).
#[cfg(feature = "full")]
pub async fn require_sync_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(tokens) = state.auth.as_deref() else {
        return ApiError::disabled().into_response();
    };
    let requested_vault = match req.headers().get(VAULT_SCOPE_HEADER) {
        None => None,
        Some(raw) => match raw.to_str() {
            Ok(value) => Some(value.trim().to_owned()),
            Err(_) => {
                return ApiError::rejection(
                    axum::http::StatusCode::BAD_REQUEST,
                    "invalid X-Persona-Vault header encoding",
                )
                .into_response();
            }
        },
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    // (device_name, default_vault, account_id, token_for_touch)
    let resolved: Option<(String, VaultScope, Option<String>, Option<&str>)> = {
        // 1. Static tokens: the pre-account single-tenant path → legacy bucket.
        if let Some(device) =
            provided.and_then(|token| tokens.authenticate(token.as_bytes()).map(str::to_owned))
        {
            Some((device, VaultScope::legacy(), None, None))
        // 2. SRP short-term device tokens: the vault follows the device's account
        //    enrollment (an authorized account_devices row), else the legacy bucket.
        } else if let Some(device) = state
            .srp
            .as_ref()
            .and_then(|srp| provided.and_then(|t| srp.authenticate_token(t)))
        {
            let owner = account_for_authorized_device(&state, &device).await;
            let vault = match &owner {
                Some(account_id) => VaultScope::personal(account_id.clone()),
                None => VaultScope::legacy(),
            };
            Some((device, vault, owner, None))
        } else if let Some(token) = provided {
            // 3. Account session tokens: the account's personal vault.
            if let Some(owner) = live_account_session_owner(&state, token).await {
                Some((
                    format!("account:{owner}"),
                    VaultScope::personal(owner.clone()),
                    Some(owner),
                    Some(token),
                ))
            } else {
                None
            }
        } else {
            None
        }
    };

    let Some((device_name, default_vault, account_id, token_to_touch)) = resolved else {
        return ApiError::unauthorized().into_response();
    };
    if let Some(token) = token_to_touch {
        touch_session_activity(&state, token).await;
    }
    let vault =
        match resolve_requested_vault(&state, requested_vault, default_vault, account_id).await {
            Ok(vault) => vault,
            Err(err) => return err.into_response(),
        };

    let mut req = req;
    req.extensions_mut().insert(DeviceName(device_name));
    req.extensions_mut().insert(vault);
    next.run(req).await
}

/// Apply an optional `X-Persona-Vault` selector on top of the identity-derived
/// default vault. Org selection is fail-closed: static/unenrolled tokens get 403,
/// unknown orgs / non-members / revoked members get 404 (no existence oracle),
/// not-yet-confirmed members get 403, and suspended orgs get 403.
#[cfg(feature = "full")]
async fn resolve_requested_vault(
    state: &AppState,
    requested: Option<String>,
    default_vault: VaultScope,
    account_id: Option<String>,
) -> Result<VaultScope, ApiError> {
    let Some(value) = requested.filter(|v| !v.is_empty()) else {
        return Ok(default_vault);
    };
    if value == "personal" {
        return Ok(default_vault);
    }
    if let Some(org_id) = value.strip_prefix("org:") {
        let org_id = org_id.trim();
        if org_id.is_empty() || org_id.len() > 128 {
            return Err(ApiError::rejection(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid X-Persona-Vault header: org id is empty or too long",
            ));
        }
        let Some(account_id) = account_id else {
            return Err(ApiError::forbidden(
                "org vault sync requires an account-bound token",
            ));
        };
        return org_vault_scope_for(state, org_id, &account_id).await;
    }
    Err(ApiError::rejection(
        axum::http::StatusCode::BAD_REQUEST,
        "invalid X-Persona-Vault header (expected 'personal' or 'org:<org_id>')",
    ))
}

/// Verify `account_id` is a confirmed member of an active org and build the
/// `("org", org_id)` scope. Shared shape with `require_org_member` in
/// `api::orgs` so sync/backups and the org member API never disagree on who
/// belongs to a tenant vault.
#[cfg(feature = "full")]
async fn org_vault_scope_for(
    state: &AppState,
    org_id: &str,
    account_id: &str,
) -> Result<VaultScope, ApiError> {
    let org_status: Option<String> = state
        .db
        .query_scalar("SELECT status FROM organizations WHERE id = ?")
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let member_status: Option<String> = state
        .db
        .query_scalar("SELECT status FROM org_members WHERE org_id = ? AND account_id = ?")
        .bind(org_id)
        .bind(account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;

    match (org_status.as_deref(), member_status.as_deref()) {
        (Some(_), None) | (Some(_), Some("revoked")) => {
            Err(ApiError::absent("organization not found"))
        }
        (Some(_), Some(member_status)) if member_status != "confirmed" => Err(ApiError::forbidden(
            "org vault sync requires confirmed membership",
        )),
        (Some("active"), Some("confirmed")) => Ok(VaultScope {
            vault_type: "org".to_owned(),
            vault_id: org_id.to_owned(),
        }),
        (Some("suspended"), Some("confirmed")) => {
            Err(ApiError::forbidden("organization is suspended"))
        }
        _ => Err(ApiError::absent("organization not found")),
    }
}

/// The owning account of a device (authorized `account_devices` enrollment only);
/// None for unenrolled devices and on lookup failure (fail-closed).
#[cfg(feature = "full")]
async fn account_for_authorized_device(state: &AppState, device_name: &str) -> Option<String> {
    state
        .db
        .query_scalar(
            "SELECT account_id FROM account_devices \
             WHERE device_name = ? AND status = 'authorized' LIMIT 1",
        )
        .bind(device_name)
        .fetch_optional(state.db.pool())
        .await
        .ok()
        .flatten()
}

/// The Bearer middleware for the instance admin surface (ADMIN-001, DR-4) —
/// dual-rail authentication:
///
/// 1. **`PERSONA_ADMIN_TOKEN` emergency/initialization token**: constant-time
///    comparison; `X-Admin-Reauth` on high-risk operations re-presents it.
/// 2. **OIDC / Passkey Super-Admin rail**: a Super-Admin's account session
///    token (from Passkey assertion login, SRP login, or session exchange) or
///    a Persona OIDC provider access token (`oidc_access_tokens` hash lookup).
///    The account must be `status = 'active'` and a Super-Admin either by
///    `accounts.is_super_admin = 1` or the `PERSONA_ADMIN_ACCOUNTS` bootstrap
///    allowlist. High-risk operations require step-up: re-presenting the
///    bearer credential in `X-Admin-Reauth` plus a fresh Passkey session
///    (issued within [`ADMIN_STEP_UP_MAX_AGE_SECS`]). A locked account's
///    session/OIDC tokens are rejected everywhere immediately.
///
/// Fail-closed: returns 503 (`ApiError::disabled`) only when no admin rail can
/// possibly be configured (no token, empty allowlist, zero DB Super-Admins);
/// otherwise bad credentials get a uniform 401. Successful requests carry
/// [`AdminIdentity`] and [`AdminSessionAuth`] extensions.
#[cfg(feature = "full")]
pub async fn require_admin_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer)
        .map(str::to_string);

    if let (Some(token), Some(admin_token)) = (provided.as_deref(), state.admin_token.as_deref()) {
        if constant_time_eq(token.as_bytes(), admin_token.as_bytes()) {
            let mut req = req;
            req.extensions_mut().insert(AdminIdentity);
            req.extensions_mut().insert(AdminSessionAuth {
                actor: "admin".to_string(),
                rail: "token".to_string(),
                token: token.to_string(),
                created_at: None,
            });
            return next.run(req).await;
        }
    }

    if let Some(token) = provided.as_deref() {
        if let Some((account_id, rail, created_at)) =
            authenticate_super_admin_credential(&state, token).await
        {
            let is_session = rail != "oidc";
            let mut req = req;
            if is_session {
                touch_session_activity(&state, token).await;
            }
            req.extensions_mut().insert(AdminIdentity);
            req.extensions_mut().insert(AdminSessionAuth {
                actor: account_id,
                rail,
                token: token.to_string(),
                created_at,
            });
            return next.run(req).await;
        }
    }

    // Fail-closed 503 only when neither rail has any configured principal.
    if state.admin_token.is_none() && state.admin_accounts.is_empty() {
        let db_super_admin: Option<i64> = state
            .db
            .query_scalar("SELECT 1 FROM accounts WHERE is_super_admin = 1 LIMIT 1")
            .fetch_optional(state.db.pool())
            .await
            .ok()
            .flatten();
        if db_super_admin.is_none() {
            return ApiError::disabled().into_response();
        }
    }
    ApiError::unauthorized().into_response()
}

/// Resolves a Super-Admin bearer credential on the OIDC/Passkey rail:
/// returns `(account_id, rail, session_created_at)` when the caller is an
/// active account and a Super-Admin (DB flag or env bootstrap allowlist).
#[cfg(feature = "full")]
async fn authenticate_super_admin_credential(
    state: &AppState,
    token: &str,
) -> Option<(String, String, Option<chrono::DateTime<chrono::Utc>>)> {
    let now = chrono::Utc::now().to_rfc3339();
    // Path A: account_sessions token (records auth_method = 'passkey' | 'srp').
    let session_row: Option<(String, String, i64, String, String)> = state
        .db
        .query_as(
            "SELECT a.id, a.username, CAST(a.is_super_admin AS BIGINT), s.auth_method, s.created_at \
             FROM account_sessions s JOIN accounts a ON a.id = s.account_id \
             WHERE s.session_token = ? AND s.expires_at > ? AND a.status = 'active' LIMIT 1",
        )
        .bind(token)
        .bind(&now)
        .fetch_optional(state.db.pool())
        .await
        .ok()
        .flatten();
    if let Some((id, username, is_sa, auth_method, created_at)) = session_row {
        if is_sa != 0 || is_bootstrap_admin(state, &id, &username) {
            return Some((id, auth_method, parse_session_created_at(&created_at)));
        }
    }

    // Path B: Persona OIDC provider access token (hash-only lookup).
    let token_hash = persona_core::auth::oidc::hash_secret(token);
    let oidc_row: Option<(String, String, i64)> = state
        .db
        .query_as(
            "SELECT a.id, a.username, CAST(a.is_super_admin AS BIGINT) \
             FROM oidc_access_tokens t JOIN accounts a ON a.id = t.account_id \
             WHERE t.token_hash = ? AND t.expires_at > ? AND a.status = 'active' LIMIT 1",
        )
        .bind(&token_hash)
        .bind(&now)
        .fetch_optional(state.db.pool())
        .await
        .ok()
        .flatten();
    let (id, username, is_sa) = oidc_row?;
    (is_sa != 0 || is_bootstrap_admin(state, &id, &username)).then_some((
        id,
        "oidc".to_string(),
        None,
    ))
}

/// Whether `id` or `username` (case-insensitive) is listed in the
/// `PERSONA_ADMIN_ACCOUNTS` bootstrap allowlist.
#[cfg(feature = "full")]
fn is_bootstrap_admin(state: &AppState, id: &str, username: &str) -> bool {
    let lower_username = username.to_ascii_lowercase();
    state
        .admin_accounts
        .iter()
        .any(|entry| entry == id || entry.to_ascii_lowercase() == lower_username)
}

/// Parses `account_sessions.created_at` (RFC3339 from Rust writers, or the
/// space-separated SQLite column default from raw SQL fixtures). Unparseable
/// timestamps return `None` — fail-closed on the step-up freshness check.
#[cfg(feature = "full")]
fn parse_session_created_at(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&chrono::Utc));
    }
    chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f")
        .ok()
        .map(|naive| naive.and_utc())
}

/// High-risk admin operations (suspend orgs, lock accounts, revoke sessions,
/// modify registration policies, manage Super-Admins):
/// - token rail: `X-Admin-Reauth` must re-present `PERSONA_ADMIN_TOKEN`;
/// - OIDC/Passkey Super-Admin rail: `X-Admin-Reauth` must re-present the live
///   session/OIDC bearer credential AND the underlying session must be a
///   Passkey-authenticated session issued within [`ADMIN_STEP_UP_MAX_AGE_SECS`].
///
/// Call this at the top of such handlers (after `require_admin_bearer`), passing
/// the caller's `AdminSessionAuth` extension.
#[cfg(feature = "full")]
pub(crate) fn check_admin_reauth(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    auth: Option<&AdminSessionAuth>,
) -> Result<(), ApiError> {
    let reauth = headers
        .get("x-admin-reauth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if let Some(auth) = auth.filter(|a| a.rail != "token") {
        // SSO / Passkey Super-Admin rail: credential re-presentation + fresh Passkey step-up.
        if reauth.is_empty() || !constant_time_eq(reauth.as_bytes(), auth.token.as_bytes()) {
            return Err(ApiError::forbidden(
                "high-risk operation requires X-Admin-Reauth to re-present the session credential",
            ));
        }
        let fresh_passkey = auth.rail == "passkey"
            && auth.created_at.is_some_and(|created| {
                let age = chrono::Utc::now()
                    .signed_duration_since(created)
                    .num_seconds();
                (-30..=ADMIN_STEP_UP_MAX_AGE_SECS).contains(&age)
            });
        if !fresh_passkey {
            return Err(ApiError::forbidden(
                "high-risk operation on the OIDC/Passkey rail requires a fresh (<=5 min) Passkey session",
            ));
        }
        return Ok(());
    }

    let Some(admin_token) = state.admin_token.as_deref() else {
        return Err(ApiError::disabled());
    };
    if !reauth.is_empty() && constant_time_eq(reauth.as_bytes(), admin_token.as_bytes()) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "high-risk operation requires the X-Admin-Reauth header",
        ))
    }
}

/// Resolves an account-bound bearer credential to `(account_id, device name)`.
/// Shared by every account-keyed surface: static tokens authenticate but carry
/// no account identity, so they never resolve (the caller rejects them with the
/// uniform 401).
#[cfg(feature = "full")]
pub(crate) async fn account_bearer_identity(
    state: &AppState,
    provided: Option<&str>,
) -> Option<(String, String)> {
    let provided = provided?;
    // SRP short-term device tokens → the owning account (authorized enrollment).
    if let Some(device) = state
        .srp
        .as_ref()
        .and_then(|srp| srp.authenticate_token(provided))
    {
        let owner = account_for_authorized_device(state, &device).await?;
        return Some((owner, device));
    }
    // Account session tokens → the session owner.
    let owner = live_account_session_owner(state, provided).await?;
    Some((owner.clone(), format!("account:{owner}")))
}

/// The Bearer middleware for the organization management surface (ORG-002,
/// MULTI_TENANT_ORG_DESIGN DR-2/DR-3). Org membership is account-keyed, so the
/// caller's [`AccountId`] is derived from the winning token and injected.
///
/// Static tokens (`PERSONA_SERVER_TOKENS`) carry no account identity and are
/// rejected, like every other failure, with the uniform 401.
#[cfg(feature = "full")]
pub async fn require_org_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(tokens) = state.auth.as_deref() else {
        return ApiError::disabled().into_response();
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    // Static tokens authenticate but carry no account — orgs are account-keyed.
    if provided
        .and_then(|token| tokens.authenticate(token.as_bytes()))
        .is_some()
    {
        return ApiError::unauthorized().into_response();
    }
    let Some((account_id, device_name)) = account_bearer_identity(&state, provided).await else {
        return ApiError::unauthorized().into_response();
    };
    if let Some(token) = provided {
        touch_session_activity(&state, token).await;
    }
    let mut req = req;
    req.extensions_mut().insert(DeviceName(device_name));
    req.extensions_mut().insert(AccountId(account_id));
    next.run(req).await
}

/// The machine-key middleware for the DR-11 org automation surface (MT-RT-001f).
///
/// Reads `X-Org-Api-Key: <client_id>:<client_secret>` and resolves it to a
/// [`MachineAuth`] principal. Verification is fail-closed and shape-uniform:
/// an unknown `client_id`, a wrong secret, a revoked key, an expired key, or a
/// key presented on the wrong org's path all answer the **identical 401**, so
/// the response never reveals which of the five it was. The org-path check is
/// part of the identity verification: a key for org A presented on org B's
/// routes is a bad credential, not an authorization error.
///
/// A live call stamps `org_api_keys.last_used_at` and writes an `org_events`
/// audit row under the machine principal (`machine_api_key:<client_id>`) —
/// the machine principal is identifiable in the audit stream and is distinct
/// from any human account actor.
#[cfg(feature = "full")]
pub async fn require_org_machine_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let unauthorized = ApiError::unauthorized();
    let provided = req
        .headers()
        .get(ORG_API_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let Some(raw) = provided.filter(|v| !v.is_empty()) else {
        return unauthorized.into_response();
    };
    // Exactly one `:` separator: `client_id:secret`. Anything else is a
    // malformed credential and gets the same 401 (no "which part was wrong").
    let Some((client_id, secret)) = raw.split_once(':') else {
        return unauthorized.into_response();
    };
    let client_id = client_id.trim();
    let secret = secret.trim();
    if client_id.is_empty() || secret.is_empty() || client_id.len() > 255 || secret.len() > 256 {
        return unauthorized.into_response();
    }
    let now = crate::db::dialect::Dialect::now_rfc3339();
    let row = match crate::db::repo::OrgApiKeysRepository::fetch_by_client_id(&state.db, client_id)
        .await
    {
        Ok(row) => row,
        Err(_) => return unauthorized.into_response(),
    };
    // Always pay the Argon2 verification — against the stored hash when the
    // client id exists, against a fixed dummy otherwise — so the refusal
    // reasons cannot be told apart by response *time* either (not just shape).
    let hash = match &row {
        Some(row) => row.secret_hash.as_str(),
        None => crate::api::org_api_key_dummy_phc(),
    };
    let matches = match crate::api::verify_org_api_secret(hash, secret) {
        Ok(v) => v,
        Err(_) => return unauthorized.into_response(),
    };
    let Some(row) = row.filter(|_| matches) else {
        return unauthorized.into_response();
    };
    // Org-path check: the key may only be presented on its own org's routes.
    // `OriginalUri` carries the full path the client sent (nesting strips the
    // `/api/v1/orgs/{org_id}/machine` prefix from `req.uri()`). A conservative
    // parse can only cause rejection.
    let original = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map(|u| u.0.path());
    let path_org = original.and_then(org_path_id);
    let expired = row.expires_at.as_deref().is_some_and(|e| e <= now.as_str());
    if row.revoked_at.is_some() || expired || path_org != Some(row.org_id.as_str()) {
        return unauthorized.into_response();
    }
    // Successful machine call: stamp last_used_at and write the audit row.
    // Failures here do not block the request — audit is best-effort, but a
    // refusal would leak nothing the 401 already does.
    let _ = crate::db::repo::OrgApiKeysRepository::touch_last_used(&state.db, &row.id, &now).await;
    let _ = state
        .db
        .query(
            "INSERT INTO org_events (id, org_id, actor_account_id, event_type, target_type, target_id, payload) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&row.org_id)
        .bind(format!("machine_api_key:{client_id}"))
        .bind("machine_call")
        .bind(Some("organization"))
        .bind(Some(&row.org_id))
        .bind(Some(
            serde_json::json!({
                "client_id": client_id,
                "path": req.uri().path(),
            })
            .to_string(),
        ))
        .execute(state.db.pool())
        .await;
    let mut req = req;
    req.extensions_mut().insert(MachineAuth {
        org_id: row.org_id.clone(),
        key_id: row.id.clone(),
        client_id: row.client_id.clone(),
        scopes: row.scope_list(),
        account_id: None,
    });
    next.run(req).await
}

/// The DR-11 machine-rail original URI -> the org id segment. The machine nest
/// sits at `/api/v1/orgs/{org_id}/machine`, so on the full path
/// (`OriginalUri`, since nesting strips that prefix from `req.uri()`) the org
/// id is the fourth segment. A shape mismatch returns `None`, which the
/// caller treats as a refusal — a conservative parse can only cause rejection.
#[cfg(feature = "full")]
fn org_path_id(path: &str) -> Option<&str> {
    let mut segments = path.strip_prefix('/')?.split('/');
    for _ in 0..3 {
        let leading = segments.next()?;
        if leading.is_empty() {
            return None;
        }
    }
    let org_id = segments.next()?;
    (!org_id.is_empty()).then_some(org_id)
}

/// The provisioning principal of an MT-IAM-001a SCIM request, injected by
/// [`require_scim_bearer`]. A SCIM token resolves to exactly one org; the
/// bearer is usable **only** on the `/scim/v2` surface (never the org
/// management API, vault content, or envelope routes — those live on
/// different nests with different gates). A missing extension means the auth
/// layer was bypassed, and extraction fails with 500.
#[derive(Clone, Debug)]
pub struct ScimAuth {
    /// The org the token belongs to (the only org it may touch).
    pub org_id: String,
    /// The token's row id (`org_scim_tokens.id`); audit actor is `scim:<id>`.
    pub token_id: String,
}

impl ScimAuth {
    /// The MT-IAM-001a audit actor for a provisioning call — identifiable in
    /// `org_events` and distinct from any human account actor.
    pub fn actor(&self) -> String {
        format!("scim:{}", self.token_id)
    }
}

/// The Bearer middleware for the MT-IAM-001a SCIM provisioning surface
/// (`/scim/v2`). Reads `Authorization: Bearer <token>`, hashes it (base64url
/// SHA-256, like notification tickets) and resolves the digest to a live
/// `org_scim_tokens` row.
///
/// Verification is fail-closed and shape-uniform: an unknown token and a
/// revoked token answer the **identical 401** (a SCIM error body), so the
/// response never reveals which state the credential is in. There is no org
/// path check because the SCIM surface carries no org segment — the token
/// itself resolves to exactly one org, and that org is injected.
///
/// Every authenticated call stamps `org_scim_tokens.last_used_at` and writes
/// an `org_events` audit row under the provisioning principal
/// (`scim:<token_id>`). Failures there do not block the request — audit is
/// best-effort, and a refusal would leak nothing the 401 already does.
#[cfg(feature = "full")]
pub async fn require_scim_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    let Some(raw) = provided.filter(|token| !token.is_empty() && token.len() <= 256) else {
        return crate::api::scim_unauthorized().into_response();
    };
    let token_hash = persona_core::auth::oidc::hash_secret(raw);
    let row = crate::db::repo::OrgScimTokensRepository::fetch_by_token_hash(&state.db, &token_hash)
        .await
        .ok()
        .flatten()
        .filter(|row| row.revoked_at.is_none());
    let Some(row) = row else {
        return crate::api::scim_unauthorized().into_response();
    };
    let now = crate::db::dialect::Dialect::now_rfc3339();
    let _ =
        crate::db::repo::OrgScimTokensRepository::touch_last_used(&state.db, &row.id, &now).await;
    let _ = state
        .db
        .query(
            "INSERT INTO org_events (id, org_id, actor_account_id, event_type, target_type, target_id, payload) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&row.org_id)
        .bind(format!("scim:{}", row.id))
        .bind("scim_call")
        .bind(Some("organization"))
        .bind(Some(&row.org_id))
        .bind(Some(
            serde_json::json!({
                "token_id": row.id,
                "path": req.uri().path(),
            })
            .to_string(),
        ))
        .execute(state.db.pool())
        .await;
    let mut req = req;
    req.extensions_mut().insert(ScimAuth {
        org_id: row.org_id,
        token_id: row.id,
    });
    next.run(req).await
}

/// The Bearer middleware for the DR-10 TOTP 2FA surface (MT-RT-001c): the
/// enroll / verify / disable / status endpoints are account-keyed, so the
/// caller's [`AccountId`] is derived from the winning token exactly like the
/// org / Send / Emergency surfaces (SRP device tokens → the owning account,
/// account session tokens → the session owner). Static tokens carry no account
/// identity and are rejected with the uniform 401.
///
/// On top of that the caller's account must match the `{account_id}` path
/// segment: the surface is mounted at `/accounts/{account_id}/2fa`, and a
/// stolen session token must not be able to enroll a second factor on another
/// account. A conservative path parse can only cause rejection, never
/// admission of the wrong account.
#[cfg(feature = "full")]
pub async fn require_account_self_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(tokens) = state.auth.as_deref() else {
        return ApiError::disabled().into_response();
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    if provided
        .and_then(|token| tokens.authenticate(token.as_bytes()))
        .is_some()
    {
        return ApiError::unauthorized().into_response();
    }
    let Some((account_id, device_name)) = account_bearer_identity(&state, provided).await else {
        return ApiError::unauthorized().into_response();
    };
    // After the two nest prefixes (/api/v1, /accounts) are stripped the
    // middleware sees `/{account_id}/2fa/...` — the first segment is the
    // account id (same shape contract as [`require_account_bearer`]).
    match account_path_id(req.uri().path()) {
        Some(path_account) if path_account == account_id => {}
        _ => return ApiError::unauthorized().into_response(),
    }
    if let Some(token) = provided {
        touch_session_activity(&state, token).await;
    }
    let mut req = req;
    req.extensions_mut().insert(DeviceName(device_name));
    req.extensions_mut().insert(AccountId(account_id));
    next.run(req).await
}

/// The Bearer middleware for the Send surface (MT-COLLAB-001, DR-7): Sends are
/// account-owned, so the caller's [`AccountId`] is derived from the winning
/// token exactly like the org surface (SRP device tokens → the owning account,
/// account session tokens → the session owner). Static tokens carry no account
/// identity and are rejected with the uniform 401. The sibling
/// `/sends/access/{id}` route is deliberately outside this gate — it is the
/// anonymous delivery end of the link.
#[cfg(feature = "full")]
pub async fn require_send_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(tokens) = state.auth.as_deref() else {
        return ApiError::disabled().into_response();
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    if provided
        .and_then(|token| tokens.authenticate(token.as_bytes()))
        .is_some()
    {
        return ApiError::unauthorized().into_response();
    }
    let Some((account_id, device_name)) = account_bearer_identity(&state, provided).await else {
        return ApiError::unauthorized().into_response();
    };
    if let Some(token) = provided {
        touch_session_activity(&state, token).await;
    }
    let mut req = req;
    req.extensions_mut().insert(DeviceName(device_name));
    req.extensions_mut().insert(AccountId(account_id));
    next.run(req).await
}

/// The Bearer middleware for the Emergency Access surface (MT-COLLAB-002,
/// DR-8): arrangements are account-owned on both ends (grantor / trustee), so
/// the caller's [`AccountId`] is derived from the winning token exactly like
/// the org and Send surfaces (SRP device tokens → the owning account, account
/// session tokens → the session owner). Static tokens carry no account
/// identity and are rejected with the uniform 401.
#[cfg(feature = "full")]
pub async fn require_emergency_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(tokens) = state.auth.as_deref() else {
        return ApiError::disabled().into_response();
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    if provided
        .and_then(|token| tokens.authenticate(token.as_bytes()))
        .is_some()
    {
        return ApiError::unauthorized().into_response();
    }
    let Some((account_id, device_name)) = account_bearer_identity(&state, provided).await else {
        return ApiError::unauthorized().into_response();
    };
    if let Some(token) = provided {
        touch_session_activity(&state, token).await;
    }
    let mut req = req;
    req.extensions_mut().insert(DeviceName(device_name));
    req.extensions_mut().insert(AccountId(account_id));
    next.run(req).await
}

/// The Bearer middleware for the DR-9 notification surface (MT-RT-001a): the
/// ticket issuer is account-keyed like the org / Send / Emergency surfaces, so
/// the caller's [`AccountId`] is derived from the winning token and static
/// tokens (which carry no account identity) are rejected with the uniform 401.
/// The sibling `/notifications/hub` upgrade route authenticates differently —
/// it may also present a short-lived ticket — so it resolves its own identity
/// in the handler instead of passing through this gate.
#[cfg(feature = "full")]
pub async fn require_notification_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(tokens) = state.auth.as_deref() else {
        return ApiError::disabled().into_response();
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    if provided
        .and_then(|token| tokens.authenticate(token.as_bytes()))
        .is_some()
    {
        return ApiError::unauthorized().into_response();
    }
    let Some((account_id, device_name)) = account_bearer_identity(&state, provided).await else {
        return ApiError::unauthorized().into_response();
    };
    if let Some(token) = provided {
        touch_session_activity(&state, token).await;
    }
    let mut req = req;
    req.extensions_mut().insert(DeviceName(device_name));
    req.extensions_mut().insert(AccountId(account_id));
    next.run(req).await
}

/// The Bearer middleware dedicated to the account routes (M2: the consumer of
/// `account_sessions` tokens).
///
/// It behaves exactly like [`require_bearer`] for the static tokens / SRP short-term
/// tokens it recognizes; on top of that it also accepts unexpired account session tokens
/// from `account_sessions` — the 15-minute tokens issued by srp/verify and the 24-hour
/// tokens issued by the sessions endpoint — but lets them through only on their own
/// account's paths (`/api/v1/accounts/{account_id}/...`; cross-account is always 401,
/// shaped like any other failure). Post-MT-002 boundary: account sessions also serve as
/// the Bearer for the sync/backups surfaces via [`require_sync_bearer`] (scoped to the
/// owning account's personal vault); events and other require_bearer routes still do
/// not consult account_sessions.
#[cfg(feature = "full")]
pub async fn require_account_bearer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(tokens) = state.auth.as_deref() else {
        return ApiError::disabled().into_response();
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer);
    // Static/SRP short-term tokens first (same order and semantics as require_bearer,
    // with no DB query).
    if let Some(device) = provided.and_then(|token| {
        tokens
            .authenticate(token.as_bytes())
            .map(str::to_owned)
            .or_else(|| state.srp.as_ref()?.authenticate_token(token))
    }) {
        let mut req = req;
        req.extensions_mut().insert(DeviceName(device));
        return next.run(req).await;
    }
    // Account session token: admitted only when the row is unexpired + the path's
    // account_id matches the owner; failing either falls into the uniform 401 (which does
    // not leak whether the row exists).
    if let (Some(token), Some(path_account)) = (provided, account_path_id(req.uri().path())) {
        if let Some(owner) = live_account_session_owner(&state, token).await {
            if owner == path_account {
                touch_session_activity(&state, token).await;
                let mut req = req;
                req.extensions_mut()
                    .insert(DeviceName(format!("account:{owner}")));
                return next.run(req).await;
            }
        }
    }
    ApiError::unauthorized().into_response()
}

/// This middleware's mount-point path -> the account_id segment (returns None on a shape
/// mismatch, and session-token paths are then not admitted — fail-closed).
///
/// axum 0.8's `nest` strips the prefix before handing off to the inner router; after the
/// two nesting levels `/api/v1` and `/accounts` are stripped, the middleware sees
/// `/{account_id}/...` — the first segment is the account_id. The shape is used only for
/// the session token's path-ownership comparison (first segment not equal to the token's
/// owning account -> 401); a conservative parse can only cause rejection, never admit the
/// wrong account.
#[cfg(feature = "full")]
fn account_path_id(path: &str) -> Option<&str> {
    let account_id = path.strip_prefix('/')?.split('/').next()?;
    (!account_id.is_empty()).then_some(account_id)
}

/// Look up the owning account_id of an unexpired account session (the TTL check uses the
/// same convention as the issuing/evidence-verification side: an RFC3339 string
/// comparison of `expires_at > now`).
#[cfg(feature = "full")]
async fn live_account_session_owner(state: &AppState, token: &str) -> Option<String> {
    state
        .db
        .query_scalar::<String>(
            "SELECT account_id FROM account_sessions
         WHERE session_token = ? AND expires_at > ?
           AND account_id IN (SELECT id FROM accounts WHERE status = 'active') LIMIT 1",
        )
        .bind(token)
        .bind(chrono::Utc::now().to_rfc3339())
        .fetch_optional(state.db.pool())
        .await
        .ok()
        .flatten()
}

/// The consumption-side activity touch for session tokens (last_activity_at; a failure
/// does not block the request).
#[cfg(feature = "full")]
async fn touch_session_activity(state: &AppState, token: &str) {
    let _ = state
        .db
        .query("UPDATE account_sessions SET last_activity_at = ? WHERE session_token = ?")
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(token)
        .execute(state.db.pool())
        .await;
}

/// Parse `Bearer <token>`: the scheme is case-insensitive, the token matches exactly.
pub(crate) fn extract_bearer(value: &HeaderValue) -> Option<&str> {
    let value = value.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// Constant-time comparison: length differences are folded into the accumulator, with no
/// early exit anywhere.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut acc = (a.len() ^ b.len()) as u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    bool::from(acc.ct_eq(&0))
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::{constant_time_eq, AuthTokens};

    #[test]
    fn constant_time_eq_matches_equal_slices() {
        assert!(constant_time_eq(b"token", b"token"));
        assert!(!constant_time_eq(b"token", b"tokeN"));
    }

    #[test]
    fn constant_time_eq_rejects_different_lengths_and_empty() {
        assert!(!constant_time_eq(b"token", b"tok"));
        assert!(!constant_time_eq(b"", b"token"));
        assert!(constant_time_eq(b"", b""));
    }

    // Revocation closure (device lifecycle): revoke_device clears all of that device's
    // unexpired tokens and pending handshakes; other devices' tokens are untouched;
    // repeated revocation is a no-op.
    #[test]
    fn revoke_device_evicts_tokens_and_challenges_for_that_device_only() {
        use super::{SrpAuthState, SrpChallengeEntry};

        let srp = SrpAuthState::new();
        let a1 = srp.issue_token("laptop");
        let a2 = srp.issue_token("laptop");
        let b1 = srp.issue_token("phone");
        srp.store_challenge(
            "sess-a".to_string(),
            SrpChallengeEntry {
                device_name: "laptop".to_string(),
                verifier: vec![0; 512],
                b_priv: vec![1; 32],
                client_public: vec![2; 32],
                expires_at: std::time::Instant::now() + std::time::Duration::from_secs(60),
            },
        );

        assert_eq!(srp.revoke_device("laptop"), 2);
        assert_eq!(srp.authenticate_token(&a1), None);
        assert_eq!(srp.authenticate_token(&a2), None);
        assert_eq!(srp.authenticate_token(&b1).as_deref(), Some("phone"));
        assert!(srp.take_challenge("sess-a").is_none());
        // Repeated revocation is a no-op
        assert_eq!(srp.revoke_device("laptop"), 0);
    }

    #[test]
    fn parse_accepts_multiple_named_devices() {
        let tokens = AuthTokens::parse("laptop:tok1,phone:tok2, tablet:tok3 ").unwrap();
        assert_eq!(tokens.authenticate(b"tok1"), Some("laptop"));
        assert_eq!(tokens.authenticate(b"tok2"), Some("phone"));
        assert_eq!(tokens.authenticate(b"tok3"), Some("tablet"));
        assert_eq!(tokens.authenticate(b"nope"), None);
        assert_eq!(tokens.authenticate(b""), None);
    }

    #[test]
    fn parse_returns_empty_collection_for_blank_spec() {
        assert!(AuthTokens::parse("").unwrap().is_empty());
        assert!(AuthTokens::parse(" , ").unwrap().is_empty());
    }

    #[test]
    fn parse_rejects_malformed_entries() {
        // Missing separator / empty name / empty token / duplicate device name / name or
        // token containing whitespace
        assert!(AuthTokens::parse("laptop").is_err());
        assert!(AuthTokens::parse(":tok").is_err());
        assert!(AuthTokens::parse("laptop:").is_err());
        assert!(AuthTokens::parse("lap top:tok").is_err());
        assert!(AuthTokens::parse("laptop:to k").is_err());
        assert!(AuthTokens::parse("laptop:tok,laptop:tok2").is_err());
        // "a:b,c" gets truncated by split(',') into "a:b" (legal) — a leftover comma cannot
        // exist inside an entry, but the explicit illegal-character check is a backstop
        // against format changes
    }

    #[test]
    fn parse_rejects_overlong_device_names() {
        let name = "x".repeat(65);
        assert!(AuthTokens::parse(&format!("{name}:tok")).is_err());
        let name = "x".repeat(64);
        assert!(AuthTokens::parse(&format!("{name}:tok")).is_ok());
    }

    #[test]
    fn single_token_authenticates_as_default_device() {
        let tokens = AuthTokens::single("legacy");
        assert_eq!(tokens.authenticate(b"legacy"), Some("default"));
        assert_eq!(tokens.authenticate(b"other"), None);
    }

    #[test]
    fn account_path_id_extracts_the_account_segment_only() {
        use super::account_path_id;
        // The mount-point shape after axum 0.8's two nesting levels (/api/v1, /accounts)
        // strip their prefixes
        assert_eq!(account_path_id("/abc/devices"), Some("abc"));
        assert_eq!(account_path_id("/abc"), Some("abc"));
        assert_eq!(account_path_id("/abc/sessions/tok"), Some("abc"));
        // Empty segment / not starting with `/`: always None (fail-closed; a shape
        // deviation can only cause rejection)
        assert_eq!(account_path_id("/"), None);
        assert_eq!(account_path_id(""), None);
        assert_eq!(account_path_id("abc/devices"), None);
    }

    #[test]
    fn authenticate_does_not_short_circuit_on_earlier_match() {
        // After an earlier entry hits, the loop still runs to completion: the absence of an
        // early exit cannot be asserted directly in these semantics, but every hit path
        // must return the first winning entry's device name.
        let tokens = AuthTokens::parse("a:t1,b:t2").unwrap();
        assert_eq!(tokens.authenticate(b"t1"), Some("a"));
        assert_eq!(tokens.authenticate(b"t2"), Some("b"));
    }
}
